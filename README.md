# LogSentinel SIEM - Analiză corelată a log-urilor de securitate

**LogSentinel SIEM** este o aplicație C++ orientată pe obiecte care citește log-uri de securitate din mai multe surse (SSH, firewall, DNS, FTP, HTTPS, VPN), caută atacuri specifice fiecărei surse, corelează atacurile *multi-stage* (recunoaștere de rețea urmată de compromiterea autentificării) și te ajută să reacționezi: investigarea unui IP, whitelist / blacklist, comenzi de blocare în firewall. Are o consolă text și un dashboard interactiv în terminal (FTXUI).

---

## Cum rulezi programul

### 1. Compilare

Ai nevoie de CMake 3.28+ și de un compilator C++23 (g++, clang sau Visual Studio). La prima configurare CMake descarcă bibliotecile externe (FTXUI, CLI11, nlohmann/json), deci ai nevoie de internet. Din folderul proiectului:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
cmake --install build
```

Programul compilat ajunge în `install_dir/bin/`, împreună cu folderul `assets/` (log-urile de exemplu).

### 2. Pornire

```bash
cd install_dir/bin
./oop_main                                   # consola text (pe Windows: oop_main.exe)
./oop_main --tui --load ssh=assets/sample_ssh.log --load vpn=assets/sample_vpn.log   # dashboard-ul
./oop_main --load dns=assets/sample_dns.log --export raport.json                     # raport JSON
./oop_main --help                            # toate argumentele
```

| Argument | Ce face |
|---|---|
| `--tui` | pornește dashboard-ul interactiv în loc de consola text |
| `--load sursa=fisier` | încarcă un fișier de log înainte de pornire (se poate repeta) |
| `--export fisier.json` | la ieșire scrie un raport JSON (numărul de evenimente și de alerte pe gravitate) |

### 3. Prima sesiune în consolă

```
logsentinel> surse                                 sursele de log-uri, fiecare cu numărul ei
logsentinel> load ssh assets/sample_ssh.log        încarci log-uri SSH (merge și cu numărul: load 1 ...)
logsentinel> load fw assets/sample_fw.log          pachete de firewall
logsentinel> load vpn assets/sample_vpn.log        conexiuni VPN
logsentinel> scan                                  cauți atacuri; la final te întreabă ce IP-uri pui în blacklist
logsentinel> ip 198.51.100.23                      tot ce a făcut atacatorul din exemplu, în fiecare sursă
logsentinel> blacklist howto 198.51.100.23         comanda care îl blochează în firewall
logsentinel> exit
```

Pentru orice comandă, `help <comanda>` îți arată sintaxa și exemple (de exemplu `help scan`). Ghidurile: `help logs` (formatul log-urilor), `help liste` (whitelist / blacklist), `help alerte` (ce înseamnă fiecare alertă), `help generator` (generatorul de log-uri).

### 4. Rulare cu un scenariu din fișier

```bash
./oop_main < tastatura.txt
```

`tastatura.txt` conține comenzile (și răspunsurile la întrebări) pe care CI-ul le rulează la fiecare push.

---

## Sursele de log-uri

Fiecare sursă e o clasă derivată din `LogSource`, cu formatul ei de linie și detecțiile ei. Sursele au un număr (în ordinea de mai jos), pe care îl poți folosi în loc de nume în `load`, `show` și `ingest`.

| Nr. | Sursa | O linie din log | Ce detectează |
|---|---|---|---|
| 1 | `ssh` | `Oct 12 14 02 10 192.168.1.50 1` (1 = parolă greșită) | brute-force: multe parole greșite de la același IP, într-o fereastră de timp |
| 2 | `fw` | `Oct 12 14 01 05 203.0.113.77 22 TCP 1` (1 = blocat) | port scan: multe porturi diferite blocate, cu accent pe serviciile critice |
| 3 | `dns` | `Oct 12 16 06 01 10.94.211.80 qxvbkzrtmw.example NXDOMAIN` | NXDOMAIN flood (malware care își caută serverul, DGA) și DNS tunneling (domenii foarte lungi) |
| 4 | `ftp` | `Oct 12 16 12 01 203.0.113.50 admin FAIL` | brute-force FTP și logări `anonymous` reușite |
| 5 | `https` | `Oct 12 16 05 02 203.0.113.10 GET /admin 404` | scanare de directoare (multe 401/403/404) și căi de exploatare (`..`, `/etc/passwd`, `.env`, `UNION`) |
| 6 | `vpn` | `Oct 12 16 31 40 203.0.113.80 ana BR OK` | „călătorie imposibilă” (același utilizator din două țări la mai puțin de 2 ore) și brute-force VPN |

Peste toate sursele, `Analyzer` mai face:
* **atacul în două etape**: același IP a făcut port scan (firewall) și apoi brute-force (SSH), adică cea mai gravă alertă;
* **blacklist**: orice activitate a unui IP din blacklist, din orice sursă, dă alertă.

Exemplele din `assets/` sunt legate între ele: `198.51.100.23` scanează porturi, ghicește parole SSH, apare în HTTPS și încearcă VPN-ul, iar `10.94.211.80` se loghează prin SSH și apoi face DNS tunneling.

---

## Dashboard-ul (`--tui`)

Navigare: stânga / dreapta între tab-uri, jos ca să intri într-un tab, Enter pe butoane, `q` sau Ctrl+C ca să ieși.

| Tab | Ce vezi |
|---|---|
| **Dashboard** | evenimentele pe fiecare sursă, alertele pe gravitate (CRITICAL roșu, HIGH galben, MEDIUM cyan), top IP-uri și graficul activității în timp (o bară pe interval, cu numărul de evenimente deasupra și ora dedesubt) |
| **Alerte** | alertele de la CRITICAL la MEDIUM; alegi una cu săgețile și îi vezi detaliile în dreapta |
| **Surse** | alegi o sursă, îi vezi rezumatul și primele înregistrări și poți încărca un fișier direct din dashboard |
| **Căutare IP** | scrii un IP și vezi tot ce a făcut în fiecare sursă, plus alertele lui într-un tabel colorat |
| **Praguri** | muți pragurile de detecție cu slidere și vezi câte alerte ar fi **înainte** să le aplici (previzualizarea rulează pe o copie a analizorului) |

---

## Comenzile din consolă

Meniul apare la pornire și cu `help`. Comenzile se scriu cu număr sau cu nume (`4` sau `scan`), iar orice argument greșit afișează sintaxa corectă. Sursa se dă prin nume sau prin numărul din `surse`.

| Comandă | Ce face |
|---|---|
| `1` / `ingest-ssh`, `2` / `ingest-fw` | Citește N linii SSH / firewall scrise direct în consolă |
| `14` / `ingest` | La fel, pentru orice sursă: `ingest dns 2`, apoi cele 2 linii |
| `3` / `policy` | Schimbă pragurile de detecție (afișează valorile vechi → noi; refuză valorile invalide) |
| `4` / `scan` | Scanare completă și corelare, apoi statistici (top IP-uri, medie, deviație standard, activitate); întreabă ce IP-uri pui în blacklist (`da` / `nu` / `toate` / `niciunul`) |
| `5` / `ip` | Investighează un IP: înregistrările lui din fiecare sursă, alertele lui (de la CRITICAL în jos) și ce poți face mai departe |
| `6` / `archive` | Arhivează alerta prioritară și versiunea ei escaladată la Tier-2 |
| `7` / `status` | Fiecare sursă cu telemetria ei, pragurile, listele și arhiva de incidente |
| `8` / `load` | Încarcă log-uri dintr-un fișier: `load dns assets/sample_dns.log` sau `load 3 assets/sample_dns.log` |
| `9` / `help` | Ce face aplicația, primii pași și toate comenzile; `help <comanda>` pentru sintaxă și exemple |
| `10` / `show` | Primele N înregistrări dintr-o sursă: `show fw 20`, `show 6 5` |
| `11` / `local` | Log-urile reale ale calculatorului din ultimele N minute: `local ssh 30`, `local fw 60` (Linux cu `sudo`, Windows ca Administrator) |
| `12` / `whitelist` | `add` / `remove` / `list`: IP-uri de încredere, fără alerte |
| `13` / `blacklist` | `add` / `remove` / `list` / `howto` / `export` / `escalate`: IP-uri rele, comenzi de blocare, escaladare pe subnet. **Aplicația nu modifică firewall-ul singură.** |
| `15` / `surse` | Sursele de log-uri, fiecare cu numărul ei, câte înregistrări are și fișierul de exemplu |
| `0` / `exit` | Ieșire și rezumatul sesiunii |

### Log-urile reale ale calculatorului

```bash
sudo ./oop_main       # Linux: log-urile de sistem cer permisiuni
```
```
logsentinel> local ssh 30      încercările de logare SSH din ultimele 30 de minute
logsentinel> local fw 60       pachetele văzute de firewall în ultima oră
logsentinel> scan
```

Pe Windows pornești terminalul ca Administrator. Pe macOS scanarea locală nu e încă disponibilă.

### Rulare automată (cron)

Aplicația citește comenzile din input, deci poate rula fără meniu, cu comenzile dintr-un fișier `cron_commands.txt`:

```
local ssh 10
local fw 10
scan
niciunul
exit
```

```cron
# sudo crontab -e  -> la fiecare 10 minute, raportul se adaugă în fișier
*/10 * * * * cd /opt/logsentinel && ./oop_main < cron_commands.txt >> /var/log/logsentinel/report.log 2>&1
```

* Intervalul din cron și minutele din `local` trebuie să fie egale, ca să nu sari peste evenimente sau să le numeri de două ori.
* Folosește căi absolute (cron pornește cu un `PATH` minimal) și creează o dată directorul: `sudo mkdir -p /var/log/logsentinel`.
* Pe Windows: `schtasks /Create /TN "LogSentinel" /SC MINUTE /MO 10 /RU SYSTEM /TR "cmd /c cd /d C:\logsentinel && oop_main.exe < cron_commands.txt >> report.log 2>&1"`

### Generator de log-uri (`tools/loggen/`)

Script Python separat de aplicație, la **`tools/loggen/loggen.py`**, care generează log-uri SSH și firewall de test: alegi câte linii, câte să fie parole greșite, ce adrese și ce atac. Se rulează din folderul proiectului, într-un alt terminal. Detalii în [`tools/loggen/README.md`](tools/loggen/README.md); pe scurt în aplicație, cu `help generator`.

```bash
python3 tools/loggen/loggen.py                                    # mod interactiv
python3 tools/loggen/loggen.py ssh -n 20 --fails 7 -o ssh_gen.log  # 7 parole greșite + 13 logări reușite
```

---

## Arhitectura

Fiecare clasă are declarația în `.h` și implementarea în `.cpp`, în `app/`.

**Ierarhia de surse (moștenire)**
* **`LogSource`**: clasa de bază abstractă. Citirea (`ingestUntilEof` → `parseLine`) și afișarea (`print` → `doPrint`) sunt interfețe non-virtuale; `detect`, `findBlacklisted`, `clone` și restul sunt pur virtuale. Numără static toate evenimentele (`totalEvents`).
* **`SshLogSource`**, **`FirewallLogSource`**, **`DnsLogSource`**: cele 3 derivate de bază.
* **`FtpLogSource`**, **`HttpsLogSource`**: derivate adăugate ulterior.
* **`VpnLogSource`**: ultima derivată, adăugată într-un commit separat, fără să modifice restul codului.
* **`LogEntry`**, **`FirewallEntry`**, **`DnsEntry`**, **`FtpEntry`**, **`HttpsEntry`**, **`VpnEntry`**: câte o înregistrare din fiecare tip de log.
* **`EntryOps`** / **`RecordView`**: operațiile identice pe orice listă de înregistrări (afișare, numărare pe IP și pe minut, blacklist), scrise o singură dată în `EntryOps.cpp`, ca să nu se repete codul în fiecare derivată.

**Detecție și analiză**
* **`DetectionPolicy`**: pragurile de detecție; constructorul aruncă `InvalidConfigError` pentru valori imposibile.
* **`IpTracker`** / **`PortScanTracker`**: contoarele pe fereastră de timp pentru un IP; `IpTracker::findBruteForce` e folosit de SSH, FTP și VPN.
* **`Alert`**: alertă cu gravitate (`MEDIUM` / `HIGH` / `CRITICAL`) și ID unic (contor static).
* **`Analyzer`**: deține sursele (`std::vector<std::unique_ptr<LogSource>>`), le cheamă detecțiile prin pointer de bază, corelează atacurile și ordonează alertele; constructor de copiere cu `clone()` și `operator=` prin copy-and-swap.
* **`Statistics`** / **`IpAnomaly`**: top IP-uri, medie, deviație standard, z-score și activitatea în timp.

**Răspuns la incidente**
* **`Timestamp`**, **`Ipv4Address`**, **`IpRange`**: timp, adrese IPv4 și subnet-uri CIDR.
* **`IpList`**: whitelist / blacklist cu motive, salvate în fișier.
* **`FirewallBlockAdvisor`**: comenzile de blocare, anulare și verificare pentru ufw sau Windows Firewall.
* **`SubnetProposal`** / **`SubnetEscalator`**: propun blocarea unui /24 sau /16 doar când se adună IP-uri rele în aceeași rețea.
* **`LocalLogCollector`**: citește log-urile reale ale sistemului (Linux: `journalctl`; Windows: Event Log și `pfirewall.log`).

**Interfață**
* **`CommandInfo`**, **`HelpTopic`**, **`ConsoleBox`**, **`SiemConsoleApp`**: consola text (meniul, `help`, chenarele, comenzile).
* **`TuiApp`**: dashboard-ul FTXUI.

**Excepții** (ierarhie separată, cu baza `std::runtime_error`)
* **`LogSentinelError`** → **`LogFileError`** (fișier lipsă), **`MalformedLineError`** (linie de log greșită; prinsă la citire, linia e numărată ca respinsă), **`InvalidConfigError`** (praguri imposibile, sursă necunoscută, argument `--load` greșit).

### Unde găsești cerințele Temei 2

| Cerință | Unde |
|---|---|
| bază proprie + 3 derivate | `LogSource` → `SshLogSource`, `FirewallLogSource`, `DnsLogSource` |
| funcții virtuale specifice temei | `detect()` și `findBlacklisted()`, chemate în `Analyzer::runFullSiemAnalysis` prin `unique_ptr<LogSource>` |
| constructori virtuali | `clone()` în fiecare derivată, folosit de constructorul de copiere al `Analyzer` |
| afișare virtuală, interfață non-virtuală | `LogSource::print` → `doPrint`; la fel la citire: `ingestUntilEof` → `parseLine` |
| constructorul bazei din derivate | fiecare derivată: `: LogSource(sourceName)` |
| cc / `operator=` cu copy-and-swap | `Analyzer`; folosite în tab-ul Praguri din TUI (`preview = analyzer_`, apoi `analyzer_ = preview`) |
| `dynamic_cast` cu sens | `Analyzer::countDnsTunnelingSuspects`: statistica există doar la sursele DNS; corelarea firewall → SSH folosește în schimb funcția virtuală `attackStage()` |
| excepții | `Exceptions.h`; `throw` în constructorul `DetectionPolicy` și în `Analyzer::loadFile`, `try`/`catch` în `main` și în bucla de comenzi |
| `static` | `LogSource::totalEvents_`, `Alert::nextId_` |
| derivata nouă, commit separat | `VpnLogSource` + `VpnEntry` (doar fișiere noi și liniile de integrare) |

### Biblioteci externe

* [FTXUI](https://github.com/ArthurSonzogni/FTXUI) v6.1.9: dashboard-ul din terminal (`--tui`); în `TuiApp.cpp`: `ftxui/component/component.hpp`, `ftxui/component/component_options.hpp`, `ftxui/component/screen_interactive.hpp`, `ftxui/dom/elements.hpp`, `ftxui/dom/table.hpp`
* [CLI11](https://github.com/CLIUtils/CLI11) v2.7.2: argumentele din linia de comandă; în `main.cpp`: `CLI/CLI.hpp`
* [nlohmann/json](https://github.com/nlohmann/json) v3.12.0: raportul `--export`; în `main.cpp`: `nlohmann/json.hpp`

### Planificat (Tema 3)

* Modele statistice pentru probabilitatea de atac (lanțuri Markov, regresie logistică), antrenate pe date generate cu `tools/loggen`.
* Detecția scanărilor lente (tip `nmap -T1`): fereastră lungă și regularitatea pauzelor dintre pachete.

---

### Tema 0

- [x] Nume proiect (poate fi schimbat ulterior)
- [x] Scurtă descriere a temei alese, ce v-ați propus să implementați

## Tema 1

#### Cerințe

- [x] definirea a minim **3-4 clase** folosind compunere cu clasele definite de voi; moștenirile nu se iau în considerare aici
- [x] constructori de inițializare cu parametri pentru fiecare clasă
- [x] pentru o aceeași (singură) clasă: constructor de copiere, `operator=` de copiere, destructor

- [x] `operator<<` pentru **toate** clasele pentru afișare (`std::ostream`) folosind compunere de apeluri cu `operator<<`
- [x] cât mai multe `const` (unde este cazul) și funcții `private`
- [x] implementarea a minim 3 funcții membru publice pentru funcționalități netriviale specifice temei alese, dintre care cel puțin 1-2 funcții mai complexe
  * nu doar citiri/afișări sau adăugat/șters elemente într-un/dintr-un vector
- [x] scenariu de utilizare **cu sens** a claselor definite:
  * crearea de obiecte și apelarea tuturor funcțiilor membru publice în main
  * vor fi adăugate în fișierul `tastatura.txt` DOAR exemple de date de intrare de la tastatură (dacă există); dacă aveți nevoie de date din fișiere, creați alte fișiere separat
- [x] minim 52-60% din codul propriu să fie C++, `.gitattributes` configurat corect
- [x] tag de `git`: de exemplu `v0.1`
- [x] serviciu de integrare continuă (CI) cu **toate bifele**; exemplu: GitHub Actions
- [ ] code review #1 2 proiecte

## Tema 2

#### Cerințe
- [x] separarea codului din clase în `.h` (sau `.hpp`) și `.cpp`
- [x] moșteniri:
  - [x] minim o clasă de bază și **3 clase derivate** din aceeași ierarhie; cele 3 derivate moștenesc aceeași clasă de bază
  - [x] ierarhia trebuie să fie cu bază proprie, nu derivată dintr-o clasă predefinită
  - [x] funcții virtuale (pure) apelate prin pointeri de bază din clasa care conține atributul de tip pointer de bază
    - [x] minim o funcție virtuală va fi **specifică temei** (i.e. nu simple citiri/afișări sau preluate din biblioteci i.e. draw/update/render)
    - [x] constructori virtuali (clone): sunt necesari, dar nu se consideră funcții specifice temei
    - [x] afișare virtuală, interfață non-virtuală
  - [x] apelarea constructorului din clasa de bază din constructori din derivate
  - [x] clasă cu atribut de tip pointer la o clasă de bază cu derivate; aici apelați funcțiile virtuale prin pointer de bază, eventual prin interfața non-virtuală din bază
    - [x] suprascris cc/op= pentru copieri/atribuiri corecte, copy and swap
    - [x] `dynamic_cast`/`std::dynamic_pointer_cast` pentru downcast cu sens
    - [x] smart pointers (recomandat, opțional)
- [x] excepții
  - [x] ierarhie proprie cu baza `std::exception` sau derivată din `std::exception`; minim **3** clase pentru erori specifice distincte
    - [x] clasele de excepții trebuie să trateze categorii de erori distincte (exemplu de erori echivalente: citire fișiere cu diverse extensii)
  - [x] utilizare cu sens: de exemplu, `throw` în constructor (sau funcție care întoarce un obiect), `try`/`catch` în `main`
  - [x] această ierarhie va fi complet independentă de ierarhia cu funcții virtuale
- [x] funcții și atribute `static`
- [x] STL
- [x] cât mai multe `const`
- [x] funcții *de nivel înalt*, de eliminat cât mai mulți getters/setters/funcții low-level
- [x] minim 75-78% din codul propriu să fie C++; testele nu se pun, nu vă luați după procentajul din interfața web
- [x] la sfârșit: commit separat cu adăugarea unei noi clase derivate fără a modifica restul codului, **pe lângă cele 3 derivate deja adăugate** din aceeași ierarhie
  - [x] noua derivată nu poate fi una existentă care a fost ștearsă și adăugată din nou
  - [x] noua derivată va fi integrată în codul existent (adică va fi folosită, nu adăugată doar ca să fie)
- [x] tag de `git` pe commit cu **toate bifele**: de exemplu `v0.2`
- [ ] code review #2 2 proiecte

## Resurse

- [mcmarius/oop-template](https://github.com/mcmarius/oop-template): template-ul proiectului
- `tools/loggen/loggen.py`: generator propriu de log-uri de test (Python 3, fără biblioteci externe); a generat `assets/sample_ssh.log` și `assets/sample_fw.log`; celelalte fișiere din `assets/` sunt scrise de mână
- Formate de log: OpenSSH (`journalctl`), ufw / netfilter (`SRC=`, `DPT=`), Windows Security Event Log (4624 / 4625), Windows Firewall (`pfirewall.log`)
- Biblioteci externe (descărcate de CMake cu `FetchContent`, la versiunile fixate în `CMakeLists.txt`):
  - [FTXUI v6.1.9](https://github.com/ArthurSonzogni/FTXUI/tree/v6.1.9): `ftxui/component/...`, `ftxui/dom/...` în `TuiApp.cpp`
  - [CLI11 v2.7.2, `include/CLI`](https://github.com/CLIUtils/CLI11/tree/v2.7.2/include/CLI): `CLI/CLI.hpp` în `main.cpp`
  - [nlohmann/json v3.12.0](https://github.com/nlohmann/json/tree/v3.12.0): `nlohmann/json.hpp` în `main.cpp`
