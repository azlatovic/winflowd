# winflowd

*[English](README.md) | Hrvatski*

NetFlow/IPFIX exporter za Windows, napravljen po uzoru na softflowd. Program hvata
promet računala na jednoj ili više mrežnih kartica, slaže pakete u
tokove i šalje ih kao **NetFlow v9**, **IPFIX** ili **NetFlow v5** na kolektor, npr.
Graylog. Kopiju svih tokova čuva lokalno, zadano 24 sata. Zadano se izvozi
samo **IPv4**.

## 1. Hvatanje prometa

Zadano se promet hvata **Windowsovim ugrađenim mehanizmom** (`engine = ndis`):
NdisCap, isti koji koriste `netsh trace` i `pktmon`, čita se preko ETW sesije.
Ne treba nikakav dodatni driver, pa ga ne blokira ni sigurnosni softver koji
blokira drivere treće strane (npr. Bitdefender GravityZone Anti-Tampering).
Čitaju se samo zaglavlja paketa, pa winflowd podnosi i velik promet (backup,
kopiranje datoteka). Eventualni gubici vide se na kraju svake `stats:` linije
u logu (`ndis queue drops`, `etw events lost`, `etw buffers lost`).

Neke VPN i tunel kartice `ndis` ne vidi: Windowsov capture filter se ne veže
na kartice koje prenose samo IP pakete, kao što su **WireGuard** tuneli (provjera:
`Get-NetAdapterBinding -Name <kartica> -AllBindings`, nema `ms_ndiscap`). Ako
odabrana kartica u prvih 30 s ne da nijedan paket, u logu piše
`ndis capture: no packets on "..."`. Za takve kartice koristi `windivert`, koji
hvata sve kartice na IP sloju. Kriptirani promet samog tunela `ndis` i dalje
vidi na fizičkoj kartici.

Kao druga mogućnost (`engine = windivert`, u instalaciji *Capture engine* ili
`/engine windivert`) može se koristiti [WinDivert 2.2](https://reqrypt.org/windivert.html),
otvoreni driver potpisan od Microsofta (LGPL v3). Samo s njim radi opcija
`filter`. Neki antivirusni i EDR proizvodi označavaju WinDivert sumnjivim jer ga
koristi i zlonamjerni softver; Bitdefender GravityZone ga blokira kao "ranjiv
driver". Ako ga koristiš, prije šireg uvođenja dodaj ga na listu dopuštenih:

```
WinDivert64.sys  SHA256 8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2
WinDivert.dll    SHA256 c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2
```

Ako ga sigurnosni softver blokira, u logu piše `WinDivert: driver blocked`.

Oba načina daju iste tokove i vide promet ovog računala: sve što ono šalje i
prima na odabranim karticama. Promiscuous način (tuđi promet sa switcha) nije
podržan. Za velike TCP prijenose Windows koristi *large send offload*, pa
winflowd vidi manje, ali veće pakete nego što ih ide na žicu. Broj bajtova je
točan, a broj paketa može biti manji.

## Brzi test bez instalacije (prijenosna verzija)

Raspakiraj `winflowd-<verzija>-portable.zip` u neku mapu, npr. `C:\winflowd-test`, i
pokreni **administratorski** Command Prompt u toj mapi:

```bat
winflowd.exe -list
winflowd.exe -n 10.0.0.50:2055 -v
winflowd.exe -n 10.0.0.50:2055 -i "Ethernet" -v
```

- `-list` ispisuje kartice; default ruta je označena.
- Prva naredba `-n` hvata na kartici default rute.
- Druga hvata na odabranoj kartici (više kartica: `-i "Ethernet,Wi-Fi"`).
- Ctrl+C prekida rad.

Uz `-v` svaki tok se ispisuje u konzoli. Ako u istoj mapi postoji
`winflowd.ini`, čita se automatski, a opcije iz naredbenog retka imaju
prednost. U prijenosnoj verziji ini sprema podatke u `C:\ProgramData\winflowd`;
promijeni `data_dir` i `log_dir` ako želiš drugu mapu.

## 2. Instalacija: grafičko sučelje

Pokreni `winflowd-setup.exe` (traži administratorska prava) i popuni formu:

| Polje | Zadano |
|---|---|
| Ime izvora (Source name) | ime računala (može se promijeniti) |
| Source ID | 1; Observation Domain ID za grupiranje u kolektoru |
| Glavno sučelje | kartica preko koje ide default ruta (padajući izbornik); prva stavka *Automatic* prati default rutu dok servis radi (za laptope) |
| Dodatna sučelja | ostale kartice, kvačicom (za računala s više kartica), uključujući nespojeni Ethernet i Wi-Fi |
| NetFlow server | prazno; upisuje se IP adresa ili FQDN |
| Protokol / port | NetFlow v9 / 2055 (IPFIX: 4739, NetFlow v5: 2055) |

Program se instalira u `C:\Program Files\winflowd` i registrira se kao servis
**winflowd**. Pod *Startup type* bira se *Automatic* (zadano), *Automatic
(delayed start)* ili *Manual* (ne pokreće se s Windowsom); u CLI-ju `/startup
auto|delayed|manual`. Kvačica *Start the service now* (CLI: `/no-start` za
isključiti) pokreće servis odmah nakon instalacije. Ako se servis sruši,
automatski se ponovno pokreće. Servis ovisi o Windows servisu Base Filtering Engine (BFE), koji je uvijek uključen. Instalacija se pojavljuje i u *Settings → Apps*
(Programs and Features).

Ponovno pokretanje `winflowd-setup.exe` ažurira postojeću instalaciju. Polja
su tada popunjena trenutnim postavkama, a ostale postavke iz `winflowd.ini`
ostaju sačuvane.

## Snimke zaslona

| Instalacija / nadogradnja | Deinstalacija |
|---|---|
| ![Installer, install options](docs/images/setup-gui-install.png) | ![Installer, uninstall with data deletion](docs/images/setup-gui-uninstall.png) |

| Instalacija iz naredbenog retka | Servis radi |
|---|---|
| ![Command-line installation](docs/images/setup-cli-install.png) | ![winflowd service in Services](docs/images/service-running.png) |

Sve opcije naredbenog retka (`winflowd-setup.exe /help`):

![Installer help](docs/images/setup-cli-help.png)

## 3. Instalacija: naredbeni redak

Pokreni iz administratorskog Command Prompta ili PowerShella. Opcije se mogu
pisati u Windows stilu (`/server x`, `/port:2055`, `/SILENT`) ili s crticom
(`-server x`, `-port=2055`). Velika i mala slova nisu bitna.

```bat
winflowd-setup.exe interfaces
winflowd-setup.exe install /server graylog.firma.local
winflowd-setup.exe install /server 10.0.0.50 /port 2055 /protocol netflow9 ^
    /source-name SRV-01 /interface Ethernet /extra "Ethernet 2" /silent
winflowd-setup.exe uninstall
winflowd-setup.exe uninstall /purge /silent
```

- `interfaces` ispisuje popis kartica i označava onu s default rutom.
- `/interface auto` znači da servis prati default rutu dok radi (za laptope, vidi dolje).
- `uninstall` uklanja program, a podaci i logovi ostaju. Čisti i djelomične
  instalacije i ostatke (datoteke bez servisa, servis bez datoteka, naš WinDivert
  driver, podatke od ranije instalacije). WinDivert driver nekog drugog programa ne dira.
- `/silent` radi bez ikakvog ispisa i bez prozora konzole, što je pogodno za
  masovnu instalaciju (GPO, SCCM/Intune, PsExec). Rezultat je u izlaznom kodu,
  a detalji se dopisuju u `C:\ProgramData\winflowd\logs\setup.log`.
- `/quiet` samo preskače pauzu na kraju, a ispis ostaje.
- Izlazni kodovi: `0` uspjeh (eventualna upozorenja su u ispisu ili u
  setup.log), `1` greška, `2` neispravni argumenti.
- `/purge` briše i podatke i logove.
- `/interface` i `/extra` prihvaćaju naziv kartice, njezinu IP adresu ili broj
  iz popisa `interfaces`. Bez `/interface` koristi se kartica default rute.
- Kod ažuriranja se opcije koje nisu navedene preuzimaju iz postojeće konfiguracije.
- `/engine ndis|windivert` bira način hvatanja; zadano je `ndis` (ugrađeno u Windows), vidi poglavlje 1.
- `/forward-filter` uključuje filtriranje prosljeđivanja (vidi *Više računala u istoj mreži* u poglavlju 7), a `/no-forward-filter` ga isključuje. Za nove instalacije je zadano uključeno.
- `winflowd-setup.exe /?` ispisuje sve opcije.

### Source name i Source ID

- **Source name** (ime izvora): upisuje se u lokalne CSV datoteke i u log. NetFlow
  nema polje za ime, pa se ono ne šalje kolektoru.
- **Source ID**: 32-bitni broj, isto što i *Observation Domain ID* u IPFIX-u.
  Namijenjen je grupiranju u kolektoru, npr. jedan broj po lokaciji ili odjelu.
  Postavlja se u GUI-ju, s `/source-id` ili u `winflowd.ini` (`source_id`).
  - NetFlow v9 i IPFIX: šalje se u zaglavlju svakog paketa (Source ID / Observation Domain ID) i u svakom zapisu
    toka kao polje 149 *observationDomainId*. Ako kolektor ne prikazuje polja iz
    zaglavlja, ID je dostupan i kao polje zapisa.
  - NetFlow v5: šalje se kao Engine ID, pa je raspon samo 0–255.

### Start servisa

Servis se zadano pokreće kao *Automatic*, dakle odmah pri podizanju sustava.
Ako mrežna kartica ili mreža u tom trenutku još nisu spremne, servis ne javlja
grešku nego čeka da se pojave. U logu se to vidi kao
`... waiting for the interface / network to come up`.

### Automatski izbor kartice (laptopi)

S `/interface auto` (u GUI-ju stavka *Automatic*) u `winflowd.ini` piše
`interfaces = auto`. Tada vrijedi sljedeće:

- Servis pri pokretanju uzima karticu preko koje ide default ruta.
- Svakih `route_check` sekundi (zadano 30) provjerava je li se default ruta
  promijenila. Ako jest, npr. kad laptop prijeđe s kabela na Wi-Fi ili obrnuto,
  prebacuje hvatanje na novu karticu. U logu se to vidi kao
  `interface auto: default route moved to ...`.
- Ako pri pokretanju nema mreže, servis čeka da se pojavi umjesto da javi grešku.
- Ako se mreža izgubi, servis ostaje na zadnjoj kartici dok se ruta ne vrati.
- Uz `auto` se mogu dodati i fiksne dodatne kartice, npr. `interfaces = auto, Ethernet 2`.

**Default ruta kad su aktivne dvije kartice.** Ako obje kartice dobiju default
gateway (npr. obje preko DHCP-a), Windows promet prema internetu šalje rutom s
**najnižim metricom** (metric sučelja + metric rute; automatski metric daje
prednost bržoj vezi, pa žica obično pobijedi Wi-Fi). winflowd pita Windows koju bi
lokalnu adresu koristio prema internetu (pritom se ne šalje nijedan paket) i uzima
tu karticu, pa se uvijek poklapa s izborom Windowsa. Metrike se vide s
`route print -4` ili `Get-NetIPInterface -AddressFamily IPv4`. Ako su metrike
jednake, izbor nije predvidiv; tada metric na kartici postavi ručno.

Sam `auto` **ne hvata** promet koji ide drugom karticom (npr. prema njezinoj
lokalnoj podmreži). Na računalu s dvije aktivne kartice označi obje, fiksno ili
kao `auto` + druga kartica. Sam `auto` je zamišljen za laptope koji prelaze s
kabela na Wi-Fi i obrnuto. S fiksno odabranim karticama hvata se promet na svima,
bez obzira na rute; svaki paket prolazi samo jednom karticom, pa nema duplikata.

Bez `-interface` instalacijski program upisuje konkretnu karticu koja trenutno
ima default rutu, a ta se poslije ne mijenja.

## 4. Deinstalacija

Deinstalirati se može na tri načina:

- *Settings → Apps → winflowd NetFlow exporter → Uninstall*;
- `winflowd-setup.exe` u GUI-ju s odabirom **Deinstaliraj**;
- `winflowd-setup.exe uninstall` iz naredbenog retka.

Opcija *Obriši i lokalno spremljene podatke i logove* (u CLI-ju `/purge`)
briše i mapu `C:\ProgramData\winflowd`.

Ako je korišten WinDivert, pri deinstalaciji se zaustavlja i uklanja i njegov driver. Ako ga istodobno
koristi neki drugi program, driver i njegova datoteka uklanjaju se pri sljedećem
ponovnom pokretanju računala.

## 5. Gdje je što

| Što | Gdje |
|---|---|
| Program | `C:\Program Files\winflowd\winflowd.exe` |
| Konfiguracija | `C:\Program Files\winflowd\winflowd.ini` |
| Instalacijski program (za izmjene i deinstalaciju) | `C:\Program Files\winflowd\winflowd-setup.exe` |
| WinDivert (samo uz `engine = windivert`) | `C:\Program Files\winflowd\WinDivert.dll`, `WinDivert64.sys`, `LICENSE-WinDivert.txt` |
| Lokalno spremljeni tokovi | `C:\ProgramData\winflowd\data\flows-GGGG-MM-DD_HH.csv` |
| Logovi | `C:\ProgramData\winflowd\logs\winflowd-GGGG-MM-DD.log` |

Podaci i logovi su u `ProgramData`, a ne u `Program Files`, jer je to
standardno mjesto za podatke servisa na Windowsu. Obje mape mogu se
promijeniti u `winflowd.ini`.

## 6. Konfiguracija (winflowd.ini)

Nakon izmjene restartaj servis: `sc stop winflowd` pa `sc start winflowd`.
Svaka postavka u datoteci ima komentar. Najvažnije:

```ini
[collector]
server      = graylog.firma.local   ; IP ili FQDN
port        = 2055
protocol    = netflow9              ; netflow9, ipfix ili netflow5
source_name = SRV-01                ; zadano: ime računala
source_id   = 1001                  ; Source ID / Observation Domain ID (npr. jedan broj po lokaciji)

[capture]
interfaces  = Ethernet, Ethernet 2  ; prva je glavna; auto, naziv kartice, IP ili broj iz -list
route_check = 30s                   ; koliko često "auto" provjerava default rutu
engine      = ndis                  ; ndis (ugrađeno u Windows) ili windivert
filter      =                       ; neobavezno, samo uz engine = windivert, npr. tcp.DstPort != 3389
ipv6        = no                    ; samo IPv4

[timeouts]
active   = 1m
inactive = 15s
tcp_fin  = 5s

[export]
forward_filter = yes                ; primljeni broadcast/multicast ostaje lokalno, ne šalje se

[storage]
store_flows   = yes
data_dir      = C:\ProgramData\winflowd\data
retention     = 24h                 ; koliko dugo se čuvaju lokalni podaci (npr. 12h, 2d, 7d)
log_dir       = C:\ProgramData\winflowd\logs
log_retention = 7d
```

- Vremena se pišu kao `60`, `60s`, `15m`, `24h`, `7d` ili `1d12h`.
- Nepoznata ili neispravna postavka zaustavlja servis s porukom koja navodi
  redak. Poruka se zapisuje u log.
- Ako DNS ime servera još nije razrješivo, npr. odmah nakon podizanja sustava,
  winflowd pokušava ponovno svakih 10 s.

### Lokalni podaci

Za svaki sat stvara se jedna CSV datoteka koja se otvara u Excelu. Stupci su:
`start, end, duration_ms, source, interface, ifindex, direction, ip_version,
protocol, src_ip, src_port, dst_ip, dst_port, tos, tcp_flags, packets, bytes`.

Datoteke starije od `retention` brišu se automatski, a provjera se radi svakih
10 minuta. Logovi se rotiraju dnevno i brišu nakon `log_retention`.

## Testirano

| | Stanje |
|---|---|
| Windows 11 x64 | Testirano: desetak instalacija, nadogradnji i deinstalacija, kroz GUI i naredbeni redak (uključujući `/silent`), start servisa pri bootu. Testirano i s 1.0.2 uz aktivnu Aviru (WinDivert nije blokiran) |
| Windows 10 x64 | Testirano s 1.0.2: instalacija kroz GUI i naredbeni redak, uz aktivan Avast Antivirus (WinDivert nije blokiran) |
| Windows Server 2025 Standard x64 | Testirano s 1.0.2 |
| Windows Server 2016–2022 x64 | Još nije testirano; povratne informacije su dobrodošle |
| WireGuard tunel kartica | Hvata se s `windivert`; `ndis` je ne vidi (vidi poglavlje 1) |
| Ugrađeno hvatanje (`ndis`) | Testirano s testnim buildovima 1.2.0 na dva računala, svako oko 35 sati: domain controller s Bitdefender GravityZoneom (koji blokira WinDivert) i backup server s vrhovima od oko 70.000 paketa u sekundi |
| Windows na ARM64, 32-bitni Windows | Nije podržano (postoji samo x64 build) |
| Graylog, *NetFlow UDP* input, NetFlow v9 | Testirano |
| Graylog, NetFlow v5 / IPFIX | U Graylogu još nije testirano. Oba formata provjeravaju se u automatskim testovima neovisnim dekoderima |
| Ostali kolektori (ntopng, nfdump, Elastic, …) | Još nije testirano |

## Poznata ograničenja

- **Rana verzija.** Testirano na Windows 11, Windows 10 i Windows Server 2025 s Graylogom (vidi gore).
- **Instalacija još nije potpisana.** Edge može upozoriti pri preuzimanju
  (*… → Keep → Show more → Keep anyway*), a SmartScreen pri prvom pokretanju
  prikazati "Windows protected your PC" (*More info → Run anyway*). Datoteku
  provjeri prema `SHA256SUMS.txt` iz izdanja.
- **WinDivert i sigurnosni softver** (samo uz `engine = windivert`): neki
  proizvodi ga blokiraju (vidi poglavlje 1). Tamo koristi zadani `ndis`.
- **Samo vlastiti promet** računala; promiscuous način nije podržan.
- **Nema međuspremnika dok kolektor nije dostupan.** Tokovi idu preko UDP-a; ako
  kolektor nije dostupan (npr. laptop izvan firme), kolektor ih ne dobije, ali
  ostaju u lokalnim CSV datotekama.
- **Zadano samo IPv4.** IPv6 se uključuje s `ipv6 = yes` i radi samo s NetFlow v9 / IPFIX.
- **Broj paketa kod velikih prijenosa** može biti manji zbog *large send offload*
  (broj bajtova je točan).
- **NetFlow nema ime računala.** Kolektor vidi IP adresu i Source ID; `source_name`
  je samo u lokalnim podacima i logu.
- Promet na loopbacku (`127.0.0.1`) se ne hvata.
- Mape instalacije i podataka su fiksne; mape za podatke i logove mogu se
  promijeniti u `winflowd.ini`.

## 7. Graylog

1. *System → Inputs → NetFlow UDP* (za NetFlow v9/v5) ili *IPFIX UDP* (za IPFIX)
   *→ Launch new input*. Port neka bude isti kao u ini datoteci (NetFlow obično
   2055, IPFIX 4739), a bind address `0.0.0.0`. winflowd koristi samo
   standardna IANA polja, pa IPFIX input ne treba dodatnu datoteku s definicijama polja.
2. Povećaj *Receive Buffer Size* na 1–4 MB jer tokovi stižu u naletima.
3. Na firewallu dopusti UDP promet s Windows računala na taj port.

Graylog kao izvor poruke prikazuje IP adresu pošiljatelja. NetFlow nema polje
za ime računala, pa se `source_name` vidi samo u lokalnim CSV datotekama i u
logu. Za prikaz imena u Graylogu može se dodati lookup tablica (IP → ime).

Indeks sučelja (`nf_snmp_input`/`nf_snmp_output`, u IPFIX-u `ingressInterface`/`egressInterface`) je pravi Windows ifIndex
kartice. Tako se na računalu s više kartica u Graylogu vidi kroz koju je
karticu promet prošao.

### Više računala u istoj mreži (forward filtering)

Sva računala u istoj mreži (VLAN-u) primaju iste broadcast i multicast pakete:
NetBIOS (UDP 137/138), LLMNR, mDNS, SSDP, WS-Discovery, IGMP i "discovery"
promet raznih aplikacija. S winflowdom na 20 računala jedan broadcast postaje 20
zapisa u kolektoru, dok ga router koji izvozi NetFlow zabilježi jednom.

**Forward filtering** (`forward_filter = yes`, u instalaciji `/forward-filter` ili
kvačica *Forward filtering*) šalje takav promet samo s računala koje ga je
poslalo. Kopije koje prime ostala računala ostaju u njihovim lokalnim CSV
datotekama, ali se ne šalju kolektoru. DHCP se uvijek šalje (otkrivanje lažnog
DHCP servera), a unicast odgovori na LLMNR, NetBIOS i mDNS upite (npr. od alata
za lažne odgovore) također. Broj zadržanih tokova vidi se kao `not forwarded` u
`stats:` liniji loga.

Za nove instalacije zadano je uključeno (nadogradnja zadržava postojeću
postavku). Broadcast i multicast s uređaja bez winflowda (printeri, IoT, druga
računala) tada se ne šalje kolektoru. U jednoj testnoj mreži takav promet bio je
85 % tokova jednog računala (uglavnom SSDP, mDNS i NetBIOS).

## 8. Ručno pokretanje i dijagnostika

Pokreni iz administratorske konzole:

```bat
cd "C:\Program Files\winflowd"
winflowd.exe -list
sc stop winflowd
winflowd.exe -v
sc start winflowd
```

- `winflowd.exe -list` ispisuje kartice, ifIndex i default rutu (te provjerava WinDivert, ako su njegove datoteke tu).
- `sc stop winflowd` zaustavlja servis.
- `winflowd.exe -v` pokreće winflowd u konzoli s istom konfiguracijom i
  ispisuje svaki tok (Ctrl+C za kraj).
- `sc start winflowd` ponovno pokreće servis.

## 9. Kompajliranje iz izvornog koda

Potreban je Go 1.22 ili noviji. Drugi alati nisu potrebni: manifest za
administratorska prava ugrađuje se pomoću priloženog `tools/mksyso`, a
WinDivert datoteke (za opcionalni `windivert` način) nalaze se u `third_party/windivert/`.

```
go mod tidy
./build.sh          (Linux/macOS)
.\build.ps1         (Windows PowerShell)
./build.sh release  (i paketi za izdanje sa SHA256SUMS.txt u release/)
```

Verzija se čita iz datoteke `VERSION`. Rezultat se nalazi u `dist\`. Datoteka `winflowd-setup.exe` u sebi već sadrži
`winflowd.exe` i WinDivert, pa se distribuira samo ona.

Struktura:

- `cmd/winflowd/`: servis (NDIS/ETW i WinDivert hvatanje, tokovi, NetFlow v9/v5 i IPFIX, lokalno spremanje)
- `cmd/winflowd-setup/`: instalacijski program (GUI s bibliotekom lxn/walk, CLI)
- `internal/config/`: čitanje i pisanje `winflowd.ini`
- `internal/winif/`: popis kartica i određivanje default rute
- `internal/svcinst/`: Windows servis (Delayed Auto Start, oporavak nakon pada)
- `tools/mksyso/`: ugrađuje manifest u `.exe`
- `third_party/windivert/`: WinDivert 2.2.2 x64 (nepromijenjen, LGPL v3)

Testovi: `go test ./...`

## Licenca

winflowd je objavljen pod MIT licencom (vidi `LICENSE`). Ugrađene komponente
trećih strana i njihove licence navedene su u `THIRD_PARTY_NOTICES.md`.

## Politika potpisivanja koda (Code signing policy)

Vidi [CODE_SIGNING.md](CODE_SIGNING.md).
