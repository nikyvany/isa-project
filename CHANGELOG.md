<!-- Created with AI assistance (Claude, Anthropic). -->

# Changelog

Formát podle [Keep a Changelog](https://keepachangelog.com/cs/1.1.0/).

## [1.0.0]

### Implementováno

- **Příkazová řádka:** `-u`, `-p`, `-a`, `-z`, `-b`, `-w`, `--insecure`, `-h`/`--help`.
  - Kontrola hodnot a opakování.
  - Návratové kódy 64 (argumenty), 69 (socket), 71 (systém), 78 (soubory).
- **Naslouchání** na UDP a TCP:
  - bez `-a` čtyři sockety (IPv4 a IPv6), s `-a` jen zadaná adresa;
  - výpis `listening on` na `stderr`;
  - UDP odpověď odchází ze socketu, na kterém dotaz přišel.
- **Souběh:** jedno vlákno se smyčkou událostí nad `curl_multi_poll()`. Pomalý upstream ani klient nezdrží ostatní zprávy.
- **Zpracování zpráv** v pořadí podle zadání (kroky 1–8) a verdikty `local`, `blocked`, `forwarded`, `invalid`, `dropped`.
- **Odpovědi proxy:** příznaky podle zadání, kopie otázky, holý `OPT` (payload 1232).
- **Zkracování UDP odpovědí:** limit 512 B, nebo nabídnutá velikost omezená na 512..1232. Delší odpověď se nahradí kostrou s `TC` = 1 a vlastním `OPT`. TCP odpovědi se nezkracují.
- **TCP:**
  - rámce s 2bajtovou délkou, víc dotazů na spojení, pipelining;
  - zprávy rozdělené do segmentů;
  - zavření po 10 s nečinnosti;
  - limit 512 spojení.
- **Přeposílání na DoH (RFC 8484):**
  - `POST` s `application/dns-message`, ID 0;
  - HTTP/1.1 i HTTP/2;
  - ověření certifikátu (`SSL_CERT_FILE`, `--insecure`);
  - přesměrování se nesledují;
  - kontrola odpovědi;
  - `SERVFAIL` při každé chybě a po timeoutu `-w`;
  - limit 256 souběžných požadavků.
- **Zóny:**
  - `$ORIGIN`, `$TTL`, typy SOA, NS, A, AAAA, CNAME, MX; jiné registrované typy se přeskočí s varováním;
  - hashovací tabulka na zónu, empty non-terminals, nejdelší apex;
  - `ANY`, CNAME řetězce (až 8 skoků, detekce smyčky);
  - `NXDOMAIN`/NODATA se SOA s TTL `min(TTL, MINIMUM)`;
  - přednost před blocklisty.
- **Blocklisty:**
  - formát hosts(5), komentáře, CRLF, víc jmen na řádek;
  - hashovací tabulka;
  - blokování podstromu na hranici labelu, odpověď `NXDOMAIN`.
- **Chyby v souborech:** výpis `<soubor>:<řádek>: <zpráva>` a ukončení s kódem 78 před spuštěním služby.
- **Log:** jeden řádek na `stdout` za každou zprávu, zapsaný jedním `write()`.
- **Signály:**
  - `SIGINT`/`SIGTERM` (self-pipe): čekající dotazy dostanou `SERVFAIL` a zalogují se, proxy skončí s kódem 0;
  - signál před startem vede na nenulový kód;
  - `SIGPIPE` se ignoruje.
- **Automatické testy** spouštěné `make test`.

### Známá omezení

- Žádná cache a žádný `GET` podle RFC 8484.
- Zóny bez wildcardů, `$INCLUDE`, víceřádkových záznamů, escapování a delegací.
- Soubory se za běhu znovu nenačítají.
- Bez asynchronního resolveru v libcurl blokuje překlad jména upstreamu smyčku (proxy na to upozorní).
- Při vypnutí dostane TCP klient `SERVFAIL` jen tehdy, když ho socket přijme hned.
- Nad 512 TCP spojení se nová spojení hned zavírají.
- Odpovědi ze zón nepoužívají kompresi jmen.
