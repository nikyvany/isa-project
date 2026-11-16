<!-- Created with AI assistance (Claude, Anthropic): structure and text drafted with AI, reviewed by the author. -->

# ISA Project - Filtering DNS-to-DoH Proxy

**Jméno a příjmení:** Nikol Vaněčková
**xlogin:** xvanecn00

## Obsah

1. [Přehled](#1-přehled)
2. [Překlad a spuštění](#2-překlad-a-spuštění)
3. [Architektura a souběh](#3-architektura-a-souběh)
4. [Použité knihovny](#4-použité-knihovny)
5. [Zpracování DNS zpráv](#5-zpracování-dns-zpráv)
6. [Přeposílání na DoH upstream](#6-přeposílání-na-doh-upstream)
7. [Zóny](#7-zóny)
8. [Blocklisty](#8-blocklisty)
9. [TCP, UDP, signály a log](#9-tcp-udp-signály-a-log)
10. [Návrhová rozhodnutí](#10-návrhová-rozhodnutí)
11. [Zvolený veřejný DoH resolver](#11-zvolený-veřejný-doh-resolver)
12. [Ukázka komunikace (tcpdump)](#12-ukázka-komunikace-tcpdump)
13. [Testování](#13-testování)
14. [Známá omezení](#14-známá-omezení)
15. [Použití AI](#15-použití-ai)
16. [Literatura](#16-literatura)

---

## 1. Přehled

`isa-dnsproxy` je DNS proxy pro malou síť. Přijímá klasické DNS dotazy (Do53) přes **UDP i TCP**, na **IPv4 i IPv6**. Každý dotaz vyřídí jedním ze tří způsobů:

- **odpoví sama ze zón**: jména z načtených zónových souborů, např. `router.home.lan`; odpověď je autoritativní (`AA` = 1);
- **zablokuje ho**: jméno z blocklistu (reklamy, trackery) dostane `NXDOMAIN`;
- **přepošle ho**: ostatní dotazy jdou na rekurzivní resolver přes **DNS-over-HTTPS** (DoH, RFC 8484) a jeho odpověď se klientovi vrátí beze změny, jen s ID klienta.

Každá přijatá zpráva zapíše jeden řádek do logu na `stdout`.

```
klient (dig) ──Do53 UDP/TCP──▶ isa-dnsproxy ──HTTPS POST──▶ DoH resolver
                                  │   ▲
                         zóny ────┘   └──── blocklisty
```

## 2. Překlad a spuštění

### Překlad

Projekt je v C17 a staví se v referenčním prostředí [dev-envs](https://git.fit.vutbr.cz/NESFIT/dev-envs):

```sh
make NixDevShellName                          # vypíše "c"
nix develop dev-envs#isa -c nix develop dev-envs#c -c make
```

Výsledkem je spustitelný soubor `./isa-dnsproxy` v kořeni repozitáře. `Makefile` překládá s `-std=c17 -Wall -Wextra -pedantic` bez varování. Knihovnu libcurl najde přes `pkg-config`.

Další cíle:

- `make test` spustí automatické testy (kapitola [13](#13-testování));
- `make clean` smaže build a výstupy testů.

### Spuštění

```
./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]
./isa-dnsproxy -h | --help
```

| Přepínač | Význam | Výchozí |
|---|---|---|
| `-u DOH_URL` | URL DoH upstreamu (`https://`, pro lokální testy i `http://`), povinný | — |
| `-p PORT` | UDP a TCP port, 1..65535 | 53 |
| `-a ADDRESS` | jedna IPv4 nebo IPv6 adresa (bez závorek a zone indexu) | všechny lokální adresy, IPv4 i IPv6 |
| `-z ZONEFILE` | zónový soubor, lze opakovat | — |
| `-b BLOCKLIST` | blocklist, lze opakovat | — |
| `-w TIMEOUT` | timeout upstreamu v celých sekundách, 1..3600 | 3 |
| `--insecure` | vypne ověřování TLS certifikátu a jména serveru | — |

Návratové kódy (podle `sysexits.h`):

| Kód | Kdy |
|---|---|
| 0 | `-h`, nebo normální ukončení signálem `SIGINT`/`SIGTERM` |
| 64 `EX_USAGE` | chybné argumenty |
| 69 `EX_UNAVAILABLE` | socket nejde otevřít (např. port je obsazený) |
| 71 `EX_OSERR` | chyba systému (paměť, `poll`, libcurl) |
| 78 `EX_CONFIG` | chyba v zónovém souboru nebo blocklistu, soubor nejde přečíst |

Příklad (port 5300 nepotřebuje práva roota):

```sh
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -z home.lan.zone -b ads.txt
dig @127.0.0.1 -p 5300 router.home.lan A
```

Na `stderr` proxy po startu vypíše limit souběžných požadavků a jeden řádek za každý otevřený socket:

```
max outstanding upstream requests: 256
listening on 0.0.0.0:5300
listening on 0.0.0.0:5300
listening on [::]:5300
listening on [::]:5300
```

Bez `-a` jsou to čtyři sockety: UDP a TCP pro IPv4 a UDP a TCP pro IPv6. S `-a` jsou dva, pro zadanou adresu.

## 3. Architektura a souběh

### Moduly

```
                          main.c  (start, úklid)
            ┌───────────────┼──────────────────┬───────────────┐
         cli.c           zone.c            blocklist.c       net.c
     (argumenty)    (načtení zón)    (načtení blocklistů)  (listenery)
                                                               │
                          server.c  ◀───── signals.c ──────────┘
                    (smyčka událostí)    (self-pipe)
            ┌───────────────┼──────────────────┬───────────────┐
         tcp.c          process.c         upstream.c         log.c
   (TCP spojení,       (verdikt zprávy)   (DoH přes          (řádek logu
    rámce, buffery)         │              libcurl multi)     na stdout)
                  ┌─────────┼──────────┐
                dns.c  zone_answer.c  blocklist.c
          (wire format)  (odpovědi    (hledání
                          ze zón)      jmén)
```

| Soubor | Odpovědnost |
|---|---|
| `main.c` | pořadí startu (argumenty → soubory → libcurl → sockety → signály → smyčka) a úklid při každém ukončení |
| `cli.c` | parsování a kontrola argumentů, `-h` |
| `net.c` | otevření naslouchacích socketů, výpis `listening on`, zvýšení limitu otevřených souborů |
| `server.c` | smyčka událostí, společné zpracování zprávy z UDP i TCP (`handle_message`), odesílání odpovědí |
| `tcp.c` | TCP spojení: příjem, skládání rámců s 2bajtovou délkou, výstupní buffer, nečinnost, limit spojení |
| `signals.c` | obsluha `SIGINT`/`SIGTERM` přes self-pipe |
| `process.c` | kontrola zprávy v pořadí podle zadání a rozhodnutí o verdiktu |
| `dns.c` | čtení a stavba DNS zpráv v binární podobě, zkracování UDP odpovědí, tabulka typů |
| `zone.c`, `zone_answer.c` | načtení zónových souborů a odpovědi ze zón |
| `blocklist.c` | načtení blocklistů a hledání jména |
| `upstream.c` | DoH požadavky přes libcurl, kontrola odpovědí, limit souběžných požadavků |
| `log.c` | formátování a zápis řádku logu |

### Model souběhu: jedno vlákno a smyčka událostí

Proxy běží v **jednom vlákně**. Všechny sockety jsou **neblokující** a o tom, kdy se dá číst nebo psát, rozhoduje jedno čekání na všechny deskriptory najednou. Žádná operace tak nemůže zdržet ostatní: pomalý upstream čeká jen na „svůj“ dotaz a pomalý TCP klient nezdrží ostatní klienty.

Čekání zajišťuje `curl_multi_poll()` z libcurl. Funguje jako `poll()`, ale kromě našich deskriptorů hlídá i sockety HTTPS spojení, která spravuje libcurl, a sám zkrátí čekání podle časovačů libcurl (timeouty požadavků). Jedno kolo smyčky (`run_server` v `server.c`):

1. sestaví seznam sledovaných deskriptorů:
   - naslouchací sockety (čtení);
   - čtecí konec signal pipe (čtení);
   - TCP spojení: čtení, pokud klient ještě posílá, a zápis, jen pokud čeká neodeslaný výstup (jinak by se smyčka točila naprázdno);
2. `curl_multi_poll()` čeká nejvýš 1 s;
3. signál → vyprázdní pipe a ukončí smyčku;
4. UDP socket → přečte datagram a zpracuje ho; TCP socket → `accept()`;
5. TCP spojení → dopíše čekající odpovědi a přečte nová data; každá celá zpráva se zpracuje;
6. `curl_multi_perform()` posune všechny HTTPS přenosy a dokončené požadavky pošle klientům;
7. zavře ukončená a nečinná TCP spojení.

Odpovědi ze zón, blocklistů a odmítnuté zprávy vznikají **ve stejném kole**, ve kterém zpráva přišla. Přeposlané dotazy se vyřídí v pozdějším kole, až upstream odpoví. Mezitím smyčka obsluhuje další zprávy.

Vlákna jsem nepoužila: jedno vlákno nepotřebuje zámky kolem sdílených dat (seznam čekajících dotazů, log) a pořadí operací je předvídatelné. Paralelismus přeposílání zajišťuje libcurl multi rozhraní: až 256 současných požadavků, u HTTP/1.1 každý na vlastním spojení, u HTTP/2 multiplexované.

### Cesta jednoho dotazu

```
UDP datagram / TCP rámec
      │
      ▼
handle_message ──▶ process_message ──▶ verdikt
                                         │
          ┌─────────────┬────────────────┼──────────────┐
       dropped     invalid/local/blocked             forwarded
          │               │                              │
       jen log    odpověď hned + log          upstream_forward (POST)
                                                         │  ... další kola smyčky ...
                                                         ▼
                                             forward_finished: ID klienta,
                                             odpověď (nebo SERVFAIL) + log
```

## 4. Použité knihovny

| Knihovna | Projekt | Verze (VM) | Licence | K čemu slouží |
|---|---|---|---|---|
| libcurl | https://curl.se/libcurl/ | 8.21.0 | curl license (odvozená od MIT) | HTTP/1.1 a HTTP/2 přes TLS, POST požadavky na upstream, souběh přes multi rozhraní, asynchronní překlad jména upstreamu, ověření certifikátu |
| OpenSSL (přes libcurl) | https://www.openssl.org/ | 3.6.3 | Apache-2.0 | TLS pro libcurl, proxy ho nevolá přímo |
| glibc (POSIX API) | https://www.gnu.org/software/libc/ | 2.42 | LGPL-2.1+ | sockety, `getaddrinfo`/`inet_pton`, signály, soubory |

Překladač: GCC 15.2.0.

DNS zprávy parsuje a staví vlastní kód (`dns.c`), žádná DNS knihovna se nepoužívá. Testy používají jen standardní knihovnu Pythonu 3, žádné balíčky navíc.

## 5. Zpracování DNS zpráv

### Pořadí kontrol a verdikty (`process.c`)

Každá zpráva dostane právě jeden verdikt. Rozhoduje první neúspěšná kontrola:

| Krok | Kontrola | Verdikt | RCODE |
|---|---|---|---|
| 1 | zpráva kratší než 12 B (hlavička) | `dropped` | — |
| 2 | `QR` = 1 (je to odpověď) | `dropped` | — |
| 3 | `OPCODE` ≠ `QUERY` | `invalid` | `NOTIMP` |
| 4 | `QDCOUNT` ≠ 1 | `invalid` | `FORMERR` |
| 5 | otázka nejde přečíst | `invalid` | `FORMERR` |
| 6 | ostatní sekce nejdou přeskočit, víc než jeden `OPT`, `OPT` mimo additional sekci nebo s jiným vlastníkem než root | `invalid` | `FORMERR` |
| 7 | `QCLASS` ≠ `IN` | `invalid` | `NOTIMP` |
| 8 | `QTYPE` je `AXFR` nebo `IXFR` | `invalid` | `REFUSED` |
| 9 | jméno patří do načtené zóny | `local` | `NOERROR`/`NXDOMAIN` |
| 9 | jinak jméno odpovídá blocklistu | `blocked` | `NXDOMAIN` |
| 9 | jinak | `forwarded` | RCODE upstreamu, nebo `SERVFAIL` |

Na `dropped` zprávy proxy neodpovídá: bez hlavičky nemá ID a odpověď na odpověď by mohla vést ke smyčce mezi dvěma servery. Po `dropped` zprávě na TCP proxy spojení zavře.

`process_message` nedělá žádné I/O. Vrátí verdikt, přečtené údaje z dotazu (`Dns_query`) a případně hotovou odpověď. Díky tomu ji stejně používají UDP i TCP.

### Čtení zprávy (`dns.c`)

- **Čísla** jsou big-endian a čtou se po bajtech (`read_u16`). Nezáleží tak na zarovnání ani na procesoru.
- **Otázka** (`dns_parse_question`) se čte až po krocích 3 a 4, od bajtu 12. Jméno je posloupnost labelů `délka + znaky` zakončená nulou. Odmítne se:
  - délkový bajt 64..191 (rezervované typy labelů);
  - kompresní ukazatel (192..255);
  - jméno delší než 255 B;
  - jméno, `QTYPE` nebo `QCLASS` přesahující konec zprávy.

  Pro log se jméno převede na text jako u `dig`: malá písmena, speciální znaky `\c`, netisknutelné `\DDD`.
- **Ostatní sekce** (`dns_scan_sections`) se jen přeskočí. U každého záznamu se přeskočí jméno (tady je komprese povolená; ukazatel jméno ukončí) a 10 B pevné části, pak `RDLENGTH` bajtů dat. Kontroluje se jen, že nic nepřesahuje konec zprávy. U `OPT` záznamů se zjistí jejich počet, umístění a vlastník. Z prvního `OPT` se vezme velikost UDP bufferu klienta (pole `CLASS`, RFC 6891).
- Velikost písmen se porovnává jen u ASCII písmen (RFC 4343), proto vlastní `ascii_lower`, ne `tolower` závislé na locale.

### Stavba odpovědí

Odpovědi, které proxy staví sama (`dns_response_start`), mají:

- ID z dotazu;
- `QR` = 1;
- `OPCODE`, `RD` a `CD` zkopírované z dotazu;
- `RA` = 1;
- `AA` = 1 jen u `local`;
- `TC` = `AD` = `Z` = 0;
- otázku zkopírovanou bajt po bajtu, pokud ji krok 5 přečetl; jinak `QDCOUNT` = 0.

Pokud dotaz prošel krokem 6 a měl `OPT`, odpověď dostane vlastní holý `OPT`: vlastník root, payload 1232, verze 0, žádné volby. Záznamy ze zón se přidávají funkcí `dns_response_add_record` bez komprese jmen. Funkce hlídá, aby se vešly do 65 535 B i s `OPT`.

### Zkracování UDP odpovědí

Limit UDP odpovědi (`dns_udp_limit`):

- 512 B bez `OPT` (RFC 1035);
- s `OPT` velikost nabídnutá klientem, omezená na 512..1232 (RFC 6891 §6.2.3).

1232 B se vejde do minimálního IPv6 MTU 1280 bez fragmentace (doporučení DNS Flag Day 2020).

Delší odpověď (vlastní i přeposlanou) `dns_truncate` nahradí kostrou:

- její hlavička s `TC` = 1 a `ANCOUNT` = `NSCOUNT` = 0;
- otázka;
- `OPT`, pokud ho měl dotaz: u přeposlané odpovědi její vlastní `OPT` od upstreamu (pokud se vejde), jinak holý `OPT` proxy.

Klient pak dotaz zopakuje přes TCP. Odpovědi přes TCP se nezkracují nikdy.

## 6. Přeposílání na DoH upstream

`upstream.c` používá multi rozhraní libcurl:

- **Požadavek podle RFC 8484:**
  - `POST` na URL z `-u`;
  - tělo je DNS zpráva klienta s **ID 0** (doporučení RFC 8484 kvůli cachování v HTTP);
  - hlavičky `Content-Type: application/dns-message` a `Accept: application/dns-message`;
  - `Expect: 100-continue` je vypnuté, jinak by přidávalo zbytečnou výměnu.
- **Párování:** odpověď patří k požadavku přes vlastní HTTP přenos (`Pending_query`), ne přes DNS ID. Dva klienti se stejným ID se tak nikdy nespletou.
- **Kontrola odpovědi:** HTTP status 2xx, tělo nejvýš 65 535 B, alespoň hlavička, `QR` = 1, `OPCODE` = `QUERY`, `QDCOUNT` = 1 a stejná otázka jako v požadavku (jméno bez ohledu na velikost písmen, `QTYPE` a `QCLASS` přesně). Platná odpověď se klientovi pošle **beze změny**, jen se vrátí ID klienta (a případně se zkrátí pro UDP).
- **SERVFAIL** dostane klient hned, jak je známa chyba:
  - jméno upstreamu nejde přeložit;
  - spojení nebo TLS selže;
  - status není 2xx (přesměrování se nesledují, `CURLOPT_FOLLOWLOCATION` = 0);
  - tělo je neplatné;
  - vypršel timeout `-w` (pokrývá celý přenos, `CURLOPT_TIMEOUT_MS`);
  - je plný limit souběžných požadavků;
  - proxy se vypíná.

  Důvod chyby se vypíše jako varování na `stderr`.
- **Limit souběžných požadavků je 256.** Proxy ho vypíše při startu. U HTTP/1.1 potřebuje každý požadavek vlastní spojení, proto má libcurl povoleno až 256 spojení (`CURLMOPT_MAX_HOST_CONNECTIONS`) a nikdy požadavky neřadí do fronty. U HTTP/2 přes TLS libcurl požadavky multiplexuje.
- **Certifikát** upstreamu se ověřuje proti `SSL_CERT_FILE`, pokud je nastavená, jinak proti systémovému úložišti. `--insecure` ověřování vypne.
- **Jméno upstreamu** se překládá systémovým resolverem v libcurl. Pokud libcurl nemá asynchronní resolver, proxy na to při startu upozorní, protože překlad by blokoval smyčku.
- Odpovědi se **necachují**: každý `forwarded` dotaz vyvolá právě jeden HTTP požadavek.

## 7. Zóny

### Formát a načtení (`zone.c`)

Podporovaná podmnožina formátu RFC 1035 §5:

- direktivy `$ORIGIN` a `$TTL`;
- záznam `[vlastník] [TTL] [IN] typ data` na jednom řádku;
- `@` je apex;
- jméno bez koncové tečky je relativní k apexu;
- řádek začínající mezerou nebo tabulátorem opakuje předchozího vlastníka;
- `;` je komentář.

Podporované typy: **SOA, NS, A, AAAA, CNAME, MX**. Jiný typ registrovaný v IANA (např. `TXT`) se přeskočí s varováním na `stderr`, ale jeho vlastník v zóně **existuje**. Neznámý typ je chyba.

Data se při načtení převedou rovnou do **binární podoby** (jména jako labely, adresy přes `inet_pton`, čísla big-endian). Odpověď pak jen kopíruje bajty, při dotazu se nic nepřevádí.

Kontroluje se:

- právě jedno SOA, na apexu;
- vlastník leží v zóně;
- rozsahy čísel (TTL a SOA `MINIMUM` 0..2147483647, ostatní čítače SOA 0..4294967295, MX preference 0..65535);
- stejné TTL pro jeden typ u jednoho jména (RFC 2181);
- CNAME nemá vedle sebe jiné záznamy (RFC 1034);
- stejný apex ve dvou souborech.

Každá chyba vypíše `<soubor>:<řádek>: <zpráva>` a proxy skončí s kódem 78. Přesná duplicita záznamu se tiše přeskočí.

### Uložení

```
Zone_set ── pole zón
  └─ Zone ── apex + hashovací tabulka uzlů
       └─ Zone_node ── jméno (wire format), záznamy, příznak přeskočeného typu
            └─ Zone_record ── typ, TTL, data (wire format)
```

Každá zóna má vlastní **hashovací tabulku**:

- hash FNV-1a z malých písmen;
- otevřené adresování s lineárním sondováním;
- tabulka je nejvýš z poloviny plná a při naplnění se zdvojnásobí.

Hledání jména tak trvá konstantní čas i ve velké zóně.

Při vložení záznamu se do tabulky vloží i všichni předkové vlastníka až k apexu jako prázdné uzly (**empty non-terminals**). Když zóna obsahuje `a.b.home.lan`, jméno `b.home.lan` existuje a dotaz na něj dostane `NOERROR` s prázdnou odpovědí, ne `NXDOMAIN`. Podle RFC 8020 totiž `NXDOMAIN` znamená, že pod jménem nic není.

### Hledání a odpověď (`zone_answer.c`)

1. **Výběr zóny** (`zone_set_find`): jméno patří do zóny, když je apex nebo leží pod ním na hranici labelu. U vnořených zón vyhrává nejdelší apex.
2. **Odpověď** má `AA` = 1. Pak se opakuje:
   - jméno neexistuje → `NXDOMAIN` a SOA zóny v authority sekci;
   - jméno nemá CNAME, nebo se ptáme přímo na `CNAME` či `ANY` → záznamy dotazovaného typu (u `ANY` všechny) do answer sekce. Když žádné nejsou, `NOERROR` s prázdnou answer a SOA v authority (NODATA);
   - jméno má CNAME → CNAME do answer a pokračuje se s cílem. Cíl může být i v jiné načtené zóně.
3. **CNAME řetězec** skončí s `NOERROR` a bez SOA, když:
   - cíl leží mimo všechny zóny (klient si ho dohledá sám);
   - nastane smyčka (každý CNAME je v odpovědi jen jednou);
   - je překročeno 8 skoků.
4. **TTL SOA** v negativních odpovědích je `min(TTL SOA, MINIMUM)` (RFC 2308). Ostatní TTL se vracejí beze změny.
5. První vlastník v odpovědi se kopíruje **z dotazu**, takže zachová velikost písmen, jakou poslal klient. Některé resolvery ji náhodně mění jako ochranu proti podvrženým odpovědím.

Zóny mají přednost před blocklistem: jméno v načtené zóně se nikdy neblokuje ani nepřeposílá.

## 8. Blocklisty

### Formát (`blocklist.c`)

Každý řádek se usekne u prvního `#` a rozdělí na slova podle bílých znaků (včetně `\r`, takže fungují i konce řádků CRLF).

- První slovo s `:` je IPv6 adresa formátu hosts(5) a přeskočí se.
- Slova jen z číslic a teček (IPv4 adresa) se přeskočí.
- Ostatní slova musí být doménová jména:
  - 1..127 labelů;
  - labely o 1..63 znacích `[A-Za-z0-9-_]`;
  - nejvýš 253 znaků bez volitelné koncové tečky.
- Hlavičková jména hosts(5) (`localhost`, `broadcasthost`, `ip6-…` atd.) se ignorují.
- Na jednom řádku může být víc jmen.

Chyba vypíše `<soubor>:<řádek>: invalid domain name '…'` a proxy skončí s kódem 78.

### Uložení a hledání

- Jména se ukládají malými písmeny bez koncové tečky do **hashovací tabulky** (FNV-1a, lineární sondování, nejvýš z poloviny plná).
- Text jmen leží za sebou v jednom poli, sloty obsahují jen offset, délku a hash. 200 000 položek se tak načte zlomkem alokací.
- Položka blokuje **jméno i celý podstrom**, ale jen na hranici labelu: `ads.example.com` blokuje `x.ads.example.com`, ne `bads.example.com`.
- Při dotazu se jméno převede na text a postupně se hledá samo jméno a každý jeho předek (`x.ads.example.com`, `ads.example.com`, `example.com`, `com`). Na jeden dotaz je to nejvýš tolik hledání v tabulce, kolik má jméno labelů.
- Label obsahující znak, který v blocklistu být nemůže (např. tečku uvnitř labelu), se nikdy nepovažuje za hranici.
- Zablokovaný dotaz dostane `NXDOMAIN` bez answer a authority sekce, s `AA` = 0, pro jakýkoli `QTYPE`. Na upstream se nic neposílá.

## 9. TCP, UDP, signály a log

### UDP

- Datagram se přečte celý (buffer 65 535 B).
- Odpověď odchází **ze stejného socketu**, na kterém dotaz přišel. Klient tak vidí odpověď ze stejné adresy a portu, na který se ptal.

### TCP (`tcp.c`)

- **Rámce** mají 2bajtovou délku (RFC 1035 §4.2.2). Příjem je stavový automat: délka (2 B) → zpráva → další délka. Zpráva tak může přijít po kouscích i víc zpráv v jednom segmentu.
- Na jednom spojení může být **víc dotazů za sebou i najednou** (pipelining, RFC 7766). Odpovědi se odesílají v pořadí, v jakém jsou hotové.
- Odpovědi se ukládají do výstupního bufferu spojení a odesílají se, jen když socket hlásí, že jde psát. Pomalý klient tak nikoho nezdrží.
- Spojení se zavře:
  - po **10 s nečinnosti**;
  - když ho zavře klient (po odeslání čekajících odpovědí);
  - po `dropped` zprávě.
- Současně může být otevřeno nejvýš **512 spojení**. Další se hned zavře a klient může zkusit znovu.
- Při zavření spojení se jeho čekající dotazy na upstream „odpojí“: odpověď se po doběhnutí jen zaloguje a nikam se nezapisuje (žádný přístup do uvolněné paměti).

### Signály (`signals.c`)

- `SIGPIPE` se ignoruje: zápis do socketu zavřeného klientem nesmí proxy ukončit.
- `SIGINT` a `SIGTERM` obsluhuje **self-pipe trick**:
  - handler jen nastaví příznak typu `volatile sig_atomic_t` a zapíše jeden bajt do pipe (`write` je async-signal-safe);
  - čtecí konec pipe je mezi sledovanými deskriptory, takže probudí `curl_multi_poll()`;
  - smyčka skončí;
  - všechny dotazy čekající na upstream dostanou `SERVFAIL` a zalogují se (přes TCP jen pokud to socket přijme hned);
  - spojení a sockety se zavřou, paměť se uvolní a proxy skončí s kódem 0.
- Handlery se instalují těsně **před** výpisem `listening on`. Signál přijatý dřív ukončí proces výchozí akcí s nenulovým kódem.

### Log (`log.c`)

Každá přijatá zpráva zapíše na `stdout` právě jeden řádek, až po odeslání odpovědi nebo zahození zprávy:

```
<čas> <klient> <jméno> <typ> <verdikt> <rcode>
2026-09-15T09:57:29+02:00 127.0.0.1:50417 router.home.lan. A local NOERROR
```

- **Čas** je lokální, podle RFC 3339, s posunem `+02:00`.
- **Klient:**
  - IPv6 v hranatých závorkách, ve tvaru podle RFC 5952;
  - IPv4 mapované adresy (`::ffff:a.b.c.d`) se vypíšou jako IPv4.
- **Jméno** je malými písmeny, s escapováním jako u `dig`.
- **Typ** je zkratka IANA, nebo `TYPE<n>`.
- **RCODE** je zkratka, nebo `RCODE<n>`. U `dropped` je `-`.
- Pole, které nejde zjistit (otázka se nepřečetla), je `-`.

Řádek se zapíše **jedním voláním `write()`**, takže se řádky nikdy neprolínají. Kromě logu (a textu `-h`) na `stdout` nic nejde. Vše ostatní (`listening on`, varování, chyby) jde na `stderr`.

## 10. Návrhová rozhodnutí

Rozhodnutí v místech, kde zadání nechává volnost (MAY) nebo chování neurčuje:

| Oblast | Rozhodnutí | Proč |
|---|---|---|
| Souběh | jedno vlákno, smyčka událostí nad `curl_multi_poll()` | žádné zámky; libcurl hlídá svoje sockety i časovače ve stejném čekání |
| Limit upstreamu | 256 souběžných požadavků (zadání: aspoň 64) | u HTTP/1.1 je to 256 spojení, s rezervou pod výchozím limitem 1024 deskriptorů na Linuxu |
| Limit deskriptorů | při startu se měkký limit zvedne na tvrdý (`raise_fd_limit`) | víc spojení najednou bez chyby `EMFILE` |
| TCP spojení | nejvýš 512, další se hned zavře | ochrana deskriptorů a paměti; klient může zkusit znovu |
| Párování odpovědí z upstreamu | podle HTTP přenosu, ne podle DNS ID | dva klienti se stejným ID se nespletou |
| ID na upstream | 0 | doporučení RFC 8484 |
| Kontrola odpovědi upstreamu | `QR`, `OPCODE`, `QDCOUNT` a shodná otázka | neplatnou nebo cizí odpověď klient nedostane, dostane `SERVFAIL` |
| EDNS payload | 1232 B ve vlastním `OPT`, horní mez pro UDP | bez IP fragmentace i na IPv6 (DNS Flag Day 2020) |
| Zkracování | kostra s `TC` = 1, ne „co se vejde“ | podle zadání, jednoznačné; klient přejde na TCP |
| Jména ve vlastních odpovědích | bez komprese | jednodušší a zóny jsou malé; delší odpovědi řeší TC/TCP |
| Zóny v paměti | binární podoba, hashovací tabulka na zónu | odpověď je jen kopírování bajtů, hledání v konstantním čase |
| Empty non-terminals | předkové vlastníků se ukládají jako prázdné uzly | správné `NOERROR` vs. `NXDOMAIN` (RFC 8020) |
| Duplicitní záznam v zóně | tiše přeskočen | v DNS je sada záznamů množina |
| `*` ve jménech zón | povolený znak, ale bere se doslova | wildcardy zadání nevyžaduje |
| Vlastník v odpovědi ze zóny | velikost písmen z dotazu | resolvery s náhodnou velikostí písmen (0x20) odpověď přijmou |
| Blocklist v paměti | jedno pole textů + tabulka offsetů | 200 000 položek se načte rychle, s málo alokacemi |
| Varování | nepodporovaný typ v zóně, důvod `SERVFAIL`, chybějící asynchronní resolver v libcurl: na `stderr` | snazší diagnostika, `stdout` zůstává jen pro log |
| Platformní rozdíly | `IPV6_V6ONLY` nastavené explicitně; `SO_REUSEADDR` jen pro TCP; limit `OPEN_MAX` na macOS; explicitní odmítnutí `%` v `-a` a v AAAA (macOS `inet_pton` ho přijímá) | výchozí chování se mezi systémy liší; v kódu označeno komentářem „Platform-dependent“ |

## 11. Zvolený veřejný DoH resolver

Testováno proti **Cloudflare**: `https://cloudflare-dns.com/dns-query`. Splňuje požadavky zadání:

- podporuje RFC 8484 `POST` s `application/dns-message`;
- má veřejně důvěryhodný certifikát;
- nabízí HTTP/1.1 i HTTP/2.

Proxy na konkrétním resolveru nezávisí. Funguje s jakýmkoli upstreamem podle RFC 8484, v testech s lokálním testovacím serverem.

Ověření, že resolver přijímá POST podle RFC 8484:

1. Přímý požadavek přes `curl` s DNS zprávou jako tělem a hlavičkami podle RFC 8484:

   ```sh
   # A dotaz na www.fit.vut.cz, ID 0, RD = 1
   printf '\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x03fit\x03vut\x02cz\x00\x00\x01\x00\x01' > query.bin
   curl -sv --http1.1 -H 'Content-Type: application/dns-message' -H 'Accept: application/dns-message' \
        --data-binary @query.bin https://cloudflare-dns.com/dns-query -o response.bin
   ```

   Výstup na VM (zkráceno na podstatné řádky):

   ```
   * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / id-ecPublicKey
   * ALPN: server accepted http/1.1
   *   subject: C=US; ST=California; L=San Francisco; O="Cloudflare, Inc."; CN=cloudflare-dns.com
   *   issuer: C=US; ST=Texas; L=Houston; O=SSL Corp; CN=SSL.com SSL Intermediate CA ECC R2
   *   subjectAltName: "cloudflare-dns.com" matches cert's "cloudflare-dns.com"
   * SSL certificate verified via OpenSSL.
   > POST /dns-query HTTP/1.1
   > Host: cloudflare-dns.com
   > Content-Type: application/dns-message
   > Accept: application/dns-message
   > Content-Length: 32
   < HTTP/1.1 200 OK
   < Content-Type: application/dns-message
   < Content-Length: 48
   ```

   Resolver přijal `POST` s 32bajtovou DNS zprávou přes čisté HTTP/1.1 a vrátil `200 OK` s `application/dns-message`. Certifikát ověřený proti CA bundlu prostředí sedí na jméno `cloudflare-dns.com`. Odpověď o 48 B je 32 B dotazu + jeden záznam A (16 B).

2. Stejný dotaz přes proxy (`dig`) a přímo přes DoH (`kdig +https`, HTTP/2 `POST`) dává stejnou odpověď, liší se jen ID, TTL a padding. Viz [13.4](#134-srovnání-s-jiným-nástrojem).

## 12. Ukázka komunikace (tcpdump)

Jeden dotaz klienta přes UDP na proxy a k němu HTTPS výměna proxy s upstreamem. Zachyceno na VM:

```sh
sudo tcpdump -i any -n -c 40 'udp port 5300 or tcp port 443' &
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -z home.lan.zone -b ads.txt &
dig @127.0.0.1 -p 5300 www.example.org A
```

Šlo o první dotaz po startu proxy, takže je vidět i navázání spojení. VM se k Cloudflare připojila přes IPv6 (`fec0::…` je adresa VM v NAT síti QEMU):

```
05:47:21.128197 lo    In  IP 127.0.0.1.37312 > 127.0.0.1.5300: UDP, length 56
05:47:21.150289 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [S], seq 2503260685, win 64800, length 0
05:47:21.170436 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [S.], seq 33856001, ack 2503260686, win 65535, length 0
05:47:21.170502 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [.], ack 1, win 64800, length 0
05:47:21.174299 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [.], seq 1:1441, ack 1, win 64800, length 1440
05:47:21.174301 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [P.], seq 1441:1568, ack 1, win 64800, length 127
05:47:21.194587 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [P.], seq 1:1301, ack 1568, win 65535, length 1300
05:47:21.194587 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [.], seq 1301:2741, ack 1568, win 65535, length 1440
05:47:21.194791 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [P.], seq 2741:3719, ack 1568, win 65535, length 978
05:47:21.203069 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [P.], seq 1568:1648, ack 3719, win 65535, length 80
05:47:21.203503 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [P.], seq 1648:1876, ack 3719, win 65535, length 228
05:47:21.203599 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [P.], seq 1876:1924, ack 3719, win 65535, length 48
05:47:21.221280 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [P.], seq 3719:4310, ack 1924, win 65535, length 591
05:47:21.221454 enp0s1 Out IP6 fec0::2826:77ef:9667:ee70.46214 > 2606:4700::6810:f8f9.443: Flags [P.], seq 1924:1955, ack 4310, win 65535, length 31
05:47:21.229039 enp0s1 In  IP6 2606:4700::6810:f8f9.443 > fec0::2826:77ef:9667:ee70.46214: Flags [P.], seq 4310:4578, ack 1955, win 65535, length 268
05:47:21.229224 lo    In  IP 127.0.0.1.5300 > 127.0.0.1.37312: UDP, length 76
```

(Vynechané jsou čisté potvrzovací segmenty `Flags [.]` s `length 0` a volby TCP; celý záznam má 26 paketů.)

Popis výřezu:

1. **21.128** UDP dotaz `dig` → proxy (56 B: hlavička, otázka a `OPT` od `dig`).
2. **21.150–21.170** TCP handshake proxy → upstream na port 443 (`S`, `S.`, `.`). Proxy začala spojovat 22 ms po přijetí dotazu; mezitím libcurl asynchronně přeložil jméno `cloudflare-dns.com`.
3. **21.174** TLS Client Hello (1440 + 127 B, velký kvůli post-kvantové výměně klíčů X25519MLKEM768).
4. **21.194** Server Hello, certifikát a dokončení handshaku od serveru (1300 + 1440 + 978 B).
5. **21.203** proxy dokončí TLS handshake (80 B) a pošle šifrovaný HTTP požadavek (228 + 48 B): úvodní nastavení spojení HTTP/2, hlavičky `POST` a tělo s DNS zprávou s ID 0.
6. **21.221–21.229** šifrovaná odpověď upstreamu (591 B a 268 B: TLS session tickety, nastavení HTTP/2 a HTTP odpověď s DNS zprávou); 31 B od proxy je pravděpodobně potvrzení nastavení HTTP/2 (libcurl s Cloudflare vyjednal HTTP/2 přes ALPN). Přesné rozdělení na záznamy nejde ze šifrovaného provozu určit.
7. **21.229** UDP odpověď proxy → `dig` (76 B). `dig` ji přijal se svým ID 42312, celý dotaz trval 99 ms.

Řádek logu k tomuto dotazu:

```
2026-11-16T05:47:21+00:00 127.0.0.1:37312 www.example.org. A forwarded NOERROR
```

HTTP obsah je šifrovaný. Že jde o `POST` s `application/dns-message`, ukazuje přímo výstup `curl -v` v kapitole [11](#11-zvolený-veřejný-doh-resolver) a testy s lokálním upstreamem, které každý přijatý požadavek kontrolují.

## 13. Testování

### 13.1 Prostředí

| | |
|---|---|
| Stroj | referenční VM z `dev-envs` spuštěné v QEMU na Macu s Apple Silicon (`aarch64-linux`; hodnocení probíhá na `x86_64-linux` se stejným prostředím) |
| Commit `dev-envs` | `9aff6a51c50002d880b189657f37eff14a880413` |
| devShell | `nix develop dev-envs#isa -c nix develop dev-envs#c` |
| gcc | 15.2.0 |
| libcurl | 8.21.0 |
| Python | 3.13.15 |
| dig, kdig | DiG 9.20.26, Knot DNS 3.5.8 |
| Topologie | vše na jednom stroji přes loopback: klient (testy nebo `dig`) → proxy na `127.0.0.1`/`::1` → lokální testovací DoH server, nebo Cloudflare přes internet (ruční ukázky) |

Během vývoje se testy spouštěly i na macOS (Apple clang, libcurl ze systému). Výsledky odevzdané verze jsou z VM.

### 13.2 Automatické testy

`make test` spustí všechny sady. Každá sada spouští skutečný přeložený `./isa-dnsproxy` jako samostatný proces na volném portu, posílá mu zprávy přes skutečné sockety a kontroluje odpovědi bajt po bajtu, řádky logu, `stderr` a návratový kód. Sady jsou nezávislé a nepotřebují internet.

**Testovací DoH upstream.** `tests/test_forwarding.py` obsahuje vlastní HTTP/1.1 server (volitelně s TLS a vlastním certifikátem), který běží v procesu testu a zaznamenává každý přijatý požadavek. Testy tak ověří, že:

- požadavek je `POST` se správnými hlavičkami a ID 0;
- na každý `forwarded` dotaz připadá právě jeden požadavek;
- blokovaná jména a jména ze zón na upstream nikdy nedorazí.

Cesta v URL volí chování serveru: normální odpověď, `NXDOMAIN`, odpověď s `OPT`, zpoždění, HTTP 500, přesměrování, poškozené tělo, `QR` = 0, jiná otázka, velká odpověď.

| Sada | Počet | Co ověřuje | Proč |
|---|---|---|---|
| `tests/run_tests.sh` | 82 | neplatné a platné argumenty a jejich návratové kódy, `-h`, počet a výpis socketů s `-a` i bez, obsazený port na každém ze 4 socketů, signál před a po startu | rozhraní příkazové řádky a start musí přesně odpovídat zadání |
| `tests/test_forwarding.py` | 20 | odpověď přeposlaná beze změny kromě ID; POST podle RFC 8484 s ID 0; jeden požadavek na dotaz; RCODE ≠ NOERROR a `OPT` upstreamu beze změny; stejné ID od dvou klientů; paralelní požadavky přes HTTP/1.1; limit 256; každý důvod `SERVFAIL` (HTTP chyba, přesměrování, neplatné tělo, timeout, odmítnuté spojení, nepřeložitelné jméno, nedůvěryhodný certifikát); `--insecure`; `SSL_CERT_FILE`; `SIGTERM` s dotazem v běhu | přeposílání tvoří asi polovinu hodnocení |
| `tests/test_tcp.py` | 18 | víc dotazů na spojení; zpráva rozdělená do segmentů a dvě zprávy v jednom segmentu; pipelining; velká odpověď bez zkrácení; nečinnost 10 s; nečinné spojení nezdrží UDP; klient zavře uprostřed zprávy nebo s dotazem v běhu; polozavřené spojení; signály s otevřenými spojeními; limit 512 spojení | TCP má vlastní rámování a stav, chyby se tu projeví jen při souběhu |
| `tests/test_messages.py` | 31 | kroky 1–8 a jejich pořadí; hraniční délky labelů a jmen; komprese v otázce; `OPT` na špatném místě nebo dvakrát; příznaky, které nejsou chybou; `CH`, `AXFR`/`IXFR`, `ANY`, `HTTPS`; kopírování `RD`/`CD`; `SERVFAIL` s otázkou a `OPT`; zkracování (limit 512, nabídnutá velikost, strop 1232, zachování `OPT` upstreamu, TCP bez zkrácení) | pořadí kontrol a formát odpovědí jsou přesně dané zadáním |
| `tests/test_log.py` | 11 | každý řádek odpovídá regulárnímu výrazu ze zadání; řádky pro `forwarded`, `dropped`, `invalid`; zkratky typů; kořen `.`; escapování jména; lokální čas; IPv6 klient; TCP; žádný řádek při zavření uprostřed zprávy; dotazy v běhu při vypnutí | log čtou automatické testy, každá odchylka je chyba |
| `tests/test_blocklist.py` | 14 | formát (hosts(5), komentáře, CRLF, víc jmen na řádek, chyby s `<soubor>:<řádek>`); blokování podstromu jen na hranici labelu; `NXDOMAIN` pro každý typ; formát odpovědi; TCP; log; neplatný dotaz se neblokuje; jméno 253 znaků; 200 000 položek se načte do 5 s | blokování je čtvrtina hodnocení, výkon je požadavek zadání |
| `tests/test_zones.py` | 36 | všechny podporované typy; TTL beze změny; `ANY`; velikost písmen; NXDOMAIN a NODATA se SOA; empty non-terminals; přeskočený typ; TTL SOA = min; nejdelší apex; přednost před blocklistem; CNAME řetězce (v zóně, do jiné zóny, mimo zóny, smyčka, limit 8 skoků); `OPT`; příznaky; zkrácení přes UDP a plná odpověď přes TCP; log; odpověď do 200 ms; 46 chybných formátů; 10 souborů × 5000 záznamů se načte do 5 s | zóny jsou čtvrtina hodnocení |

Testy jsou psané v Pythonu 3 s modulem `unittest` (standardní knihovna), testy argumentů v bashi.

**Výsledek na VM:**

```
passed: 82, failed: 0, skipped: 0          # tests/run_tests.sh
Ran 20 tests in 12.264s  OK                # tests/test_forwarding.py
Ran 18 tests in 16.268s  OK                # tests/test_tcp.py
Ran 31 tests in 1.484s   OK                # tests/test_messages.py
Ran 11 tests in 3.533s   OK                # tests/test_log.py
Ran 14 tests in 2.662s   OK                # tests/test_blocklist.py
Ran 36 tests in 9.762s   OK                # tests/test_zones.py
```

Celkem 212 testů, všechny prošly. Výstup je zkrácený na souhrnné řádky. Každá sada vypisuje i jednotlivé testy (`PASS …` / `test_… ok`), celý výpis dá znovu `make test`. Překlad proběhl bez varování.

Jeden test (`test_log_line`) při prvním běhu na VM selhal. Šlo o chybu testu: hledal řádek logu podle pořadí, ale proxy zapisuje řádek až po odeslání odpovědi, takže řádek předchozího dotazu mohl dorazit později. Test teď hledá řádek podle jména a typu, stejně jako testy zadání.

Při dalším běhu jednou selhal test limitu 256 (`test_queries_above_cap_answered_servfail_at_once`). Posílal 300 UDP dotazů najednou a část se ztratila v přijímacím bufferu jádra dřív, než je proxy stihla přečíst (proxy čte jeden datagram za kolo smyčky). UDP takovou ztrátu dovoluje. Test teď posílá dotazy po 25 s pauzou 10 ms; limit se tím naplní stejně, protože upstream odpovídá až po 2 s. Výsledky výše jsou z běhu po obou opravách.

### 13.3 Ukázky s `dig`

Spuštění pro všechny ukázky (soubory `home.lan.zone` a `ads.txt` jsou příklady ze zadání):

```sh
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -z home.lan.zone -b ads.txt
```

| # | Dotaz | Očekávaný výsledek |
|---|---|---|
| 1 | `dig @127.0.0.1 -p 5300 router.home.lan A` | `NOERROR`, příznaky `qr aa rd ra`, answer `router.home.lan. 3600 IN A 192.168.1.1` |
| 2 | `dig @127.0.0.1 -p 5300 media.home.lan A` | `NOERROR`, `aa`, answer `media.home.lan. CNAME nas.home.lan.` a `nas.home.lan. A 192.168.1.20` |
| 3 | `dig @127.0.0.1 -p 5300 printer.home.lan A` | `NXDOMAIN`, `aa`, authority SOA `home.lan.` s TTL 3600 |
| 4 | `dig @127.0.0.1 -p 5300 www.ads.example.com AAAA` | `NXDOMAIN`, bez `aa`, prázdné answer i authority |
| 5 | `dig @127.0.0.1 -p 5300 www.fit.vut.cz A` | `NOERROR` s odpovědí Cloudflare, ID shodné s dotazem |

Očekávaný log:

```
<čas> 127.0.0.1:<port> router.home.lan. A local NOERROR
<čas> 127.0.0.1:<port> media.home.lan. A local NOERROR
<čas> 127.0.0.1:<port> printer.home.lan. A local NXDOMAIN
<čas> 127.0.0.1:<port> www.ads.example.com. AAAA blocked NXDOMAIN
<čas> 127.0.0.1:<port> www.fit.vut.cz. A forwarded NOERROR
```

**Skutečné výstupy z VM:**

Výpisy `dig` jsou zkrácené o řádky s časem, serverem a velikostí.

```
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 19643
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
;router.home.lan.		IN	A
router.home.lan.	3600	IN	A	192.168.1.1

;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 11433
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
;media.home.lan.			IN	A
media.home.lan.		3600	IN	CNAME	nas.home.lan.
nas.home.lan.		3600	IN	A	192.168.1.20

;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 15722
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
;printer.home.lan.		IN	A
home.lan.		3600	IN	SOA	ns1.home.lan. admin.home.lan. 2026091401 7200 3600 1209600 3600

;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 34679
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
;www.ads.example.com.		IN	AAAA

;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 28891
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
; EDE: 18 (Prohibited)
;www.fit.vut.cz.			IN	A
www.fit.vut.cz.		5235	IN	A	147.229.9.65
```

Log (VM běží v UTC, proto `+00:00`):

```
2026-11-16T05:47:52+00:00 127.0.0.1:50845 router.home.lan. A local NOERROR
2026-11-16T05:47:52+00:00 127.0.0.1:59904 media.home.lan. A local NOERROR
2026-11-16T05:47:52+00:00 127.0.0.1:49027 printer.home.lan. A local NXDOMAIN
2026-11-16T05:47:52+00:00 127.0.0.1:52403 www.ads.example.com. AAAA blocked NXDOMAIN
2026-11-16T05:47:52+00:00 127.0.0.1:37844 www.fit.vut.cz. A forwarded NOERROR
```

Všech pět výsledků odpovídá očekávání i příkladům ze zadání:

- lokální odpovědi mají `aa` a TTL ze zóny;
- `NXDOMAIN` ze zóny nese SOA s TTL `min(3600, 3600)`;
- blokovaná odpověď nemá `aa` ani authority;
- přeposlaná odpověď nese příznak `ad` a `OPT` upstreamu včetně volby EDE, beze změny.

Lokální odpovědi trvaly 0–3 ms (limit zadání je 200 ms).

### 13.4 Srovnání s jiným nástrojem

Přeposlaná odpověď se porovnala s odpovědí, kterou stejný resolver vrátí přímo přes DoH nástrojem `kdig` (Knot DNS, `POST` podle RFC 8484):

```sh
kdig @cloudflare-dns.com +https=/dns-query www.fit.vut.cz A
dig  @127.0.0.1 -p 5300 www.fit.vut.cz A
```

Očekávání: stejné sekce, záznamy a příznaky. Liší se jen ID (každý klient má vlastní) a případně TTL (podle stavu cache resolveru).

Výstup `kdig` (přímo na Cloudflare):

```
;; TLS session (TLS1.3)-(ECDHE-X25519)-(ECDSA-SECP256R1-SHA256)-(AES-256-GCM)
;; HTTP session (HTTP/2-POST)-(cloudflare-dns.com/dns-query)-(status: 200)
;; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 0
;; Flags: qr rd ra ad; QUERY: 1; ANSWER: 1; AUTHORITY: 0; ADDITIONAL: 1
;; Version: 0; flags: ; UDP size: 1232 B; ext-rcode: NOERROR
;; EDE: 18 (Prohibited)
;; PADDING: 399 B
;; www.fit.vut.cz.     		IN	A
www.fit.vut.cz.     	8624	IN	A	147.229.9.65
```

Výstup `dig` přes proxy (o 0 s později):

```
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7993
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
; EDE: 18 (Prohibited)
;www.fit.vut.cz.			IN	A
www.fit.vut.cz.		5225	IN	A	147.229.9.65
```

Srovnání:

| | `kdig` přímo | přes proxy |
|---|---|---|
| status, příznaky | `NOERROR`, `qr rd ra ad` | stejné |
| answer | `147.229.9.65` | stejné |
| `OPT` | UDP size 1232, EDE 18 | stejné |
| ID | 0 (DoH podle RFC 8484) | 7993 (ID od `dig`, proxy ho vrátila) |
| TTL | 8624 | 5225 (jiný uzel cache Cloudflare) |
| PADDING | 399 B (`kdig` si padding vyžádal) | žádný (`dig` ho nežádal a proxy dotaz nemění) |

Rozdíly jsou jen v ID, TTL a paddingu a všechny mají vysvětlení mimo proxy. `kdig` navíc potvrzuje, že Cloudflare přijímá `POST` i přes HTTP/2.

## 14. Známá omezení

- Odpovědi se necachují. Každý přeposlaný dotaz jde na upstream, což zadání povoluje.
- Podporuje se jen `POST` podle RFC 8484, ne `GET`.
- Zóny:
  - nepodporují wildcardy, `$INCLUDE`, víceřádkové záznamy (závorky) ani escapování v souborech;
  - typy mimo SOA, NS, A, AAAA, CNAME a MX se přeskočí;
  - delegace se nemodelují.
- Soubory se čtou jen při startu, za běhu se znovu nenačítají.
- Pokud libcurl na cílovém systému nemá asynchronní resolver, překlad jména upstreamu blokuje smyčku. Proxy na to při startu upozorní.
- Při vypnutí dostane TCP klient `SERVFAIL` jen tehdy, když ho socket přijme hned. Vypnutí nesmí čekat déle než 2 s. Řádek logu se zapíše vždy.
- Nad limitem 512 TCP spojení se nová spojení hned zavírají.
- Vlastní odpovědi ze zón nepoužívají kompresi jmen, takže se dřív dostanou nad limit UDP a zkrátí se (klient pak použije TCP).

## 15. Použití AI

Pomoc AI jsem vyhledávala zejména při pochopení projektu a jeho dílčích částí, komunikovala jsem s ChatGPT a Claude ohledně toho jak si projekt rozdělit na části a když jsem se zasekla u problému tak jsem hledala možné implementace na internetu a probírala s AI, která z variant dává smysl. Například při volbě velikosti různých proměnných, které jsou závislé ať už na MacOS vs Linux nebo jiných okolnostech, např. které chybové hlášky kde mají nastat. Dále jsem si nechala vygenerovat testy a testovací scénáře. A také komentáře pro zpětnou orientaci v kódu, aby byly jasnější a čitelnější. Makefile a dokumentace jsou také z velké části tvorbou AI - Claude. 

Podpůrné soubory vytvořené s pomocí AI (Claude, Anthropic), označené v hlavičce souboru:

- `Makefile`, `.gitignore`;
- `tests/*`;
- text `README.md` a `CHANGELOG.md`.

## 16. Literatura

Citace podle normy ČSN ISO 690 (směrnice FIT VUT).

1. MOCKAPETRIS, Paul. *Domain Names – Concepts and Facilities* [online]. RFC 1034. IETF, 1987 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc1034
2. MOCKAPETRIS, Paul. *Domain Names – Implementation and Specification* [online]. RFC 1035. IETF, 1987 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc1035
3. ELZ, Robert a BUSH, Randy. *Clarifications to the DNS Specification* [online]. RFC 2181. IETF, 1997 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc2181
4. ANDREWS, Mark. *Negative Caching of DNS Queries (DNS NCACHE)* [online]. RFC 2308. IETF, 1998 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc2308
5. THOMSON, Susan et al. *DNS Extensions to Support IP Version 6* [online]. RFC 3596. IETF, 2003 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc3596
6. GUSTAFSSON, Andreas. *Handling of Unknown DNS Resource Record (RR) Types* [online]. RFC 3597. IETF, 2003 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc3597
7. EASTLAKE, Donald. *Domain Name System (DNS) Case Insensitivity Clarification* [online]. RFC 4343. IETF, 2006 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc4343
8. KAWAMURA, Seiichi a KAWASHIMA, Masanobu. *A Recommendation for IPv6 Address Text Representation* [online]. RFC 5952. IETF, 2010 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc5952
9. DAMAS, Joao, GRAFF, Michael a VIXIE, Paul. *Extension Mechanisms for DNS (EDNS(0))* [online]. RFC 6891. IETF, 2013 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc6891
10. DICKINSON, John et al. *DNS Transport over TCP – Implementation Requirements* [online]. RFC 7766. IETF, 2016 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc7766
11. BORTZMEYER, Stéphane a HUQUE, Shumon. *NXDOMAIN: There Really Is Nothing Underneath* [online]. RFC 8020. IETF, 2016 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc8020
12. HOFFMAN, Paul a McMANUS, Patrick. *DNS Queries over HTTPS (DoH)* [online]. RFC 8484. IETF, 2018 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc8484
13. BELLIS, Ray a HOFFMAN, Paul. *In the DNS, QDCOUNT Is (Usually) One* [online]. RFC 9619. IETF, 2024 [cit. 2026-11-16]. Dostupné z: https://www.rfc-editor.org/rfc/rfc9619
14. *DNS Flag Day 2020* [online]. 2020 [cit. 2026-11-16]. Dostupné z: https://www.dnsflagday.net/2020/
15. *libcurl – the multiple interface* [online]. curl project [cit. 2026-11-16]. Dostupné z: https://curl.se/libcurl/c/libcurl-multi.html
16. *Pi-hole documentation: Blocking mode* [online]. Pi-hole [cit. 2026-11-16]. Dostupné z: https://docs.pi-hole.net/ftldns/blockingmode/
17. *hosts(5) – Linux manual page* [online]. man7.org [cit. 2026-11-16]. Dostupné z: https://man7.org/linux/man-pages/man5/hosts.5.html
18. *sysexits.h(3head) – Linux manual page* [online]. man7.org [cit. 2026-11-16]. Dostupné z: https://man7.org/linux/man-pages/man3/sysexits.h.3head.html
19. FOWLER, Glenn, NOLL, Landon Curt a VO, Kiem-Phong. *FNV Hash* [online]. [cit. 2026-11-16]. Dostupné z: http://www.isthe.com/chongo/tech/comp/fnv/
