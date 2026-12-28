# Audyt camoai

Rewizja `8bae23585c877f46caf1b38154c8c2227c4cc2ff` w osobnym worktree `/tmp/camo-audit-8bae235`. Darwin arm64, Apple Clang 21, CMake 4.5.2. Bez zmian implementacji i commitów. Każda grupa i podgrupa miała osobną sesję, wykonywaną kolejno. Archiwum 15 logów (`/tmp/camo-results-8bae235/AUDIT_LOGS.zip`) znajduje się lokalnie w katalogu tymczasowym. Odwołania do wierszy dotyczą wskazanej rewizji.

**Najważniejsza decyzja przed wydaniem** to ustalenie, czy profil ma chronić nazwy osób. W badanym uruchomieniu wszystkie 24 pozostały widoczne. Obecny test uruchomienia ewaluacji przepuszcza nawet całkowitą utratę trafień. Wyniki sanitizerów wymagają ponowienia po wyjaśnieniu diagnostyki zależności.

## Ranking według ryzyka i kosztu

|Poziom|ID|Znalezisko|Szacowany wysiłek|
|---|---|---|---|
|Critical|—|Brak potwierdzonych w wykonanym zakresie|—|
|High warunkowo|D1|24/24 nazw osób widocznych w profilu wymagającym ich ochrony, jeśli zastosować badaną konfigurację|Mały na weryfikację, dalszy zależy od modelu|
|Med|C1|Zerowa skuteczność nie powoduje błędu testu dev|Mały|
|Med|A1|UBSan przerywa 115 testów przy tej samej diagnostyce|Średni|
|Med|G1|Brak macOS w głównej macierzy CI|Zależny od runnera|
|Low|E1|Zmienne zależności obrazu|Mały do średniego|
|Low|G2|Powtórzone indeksy zakładek|Mały|
|Low|F1|Kopie callbacków JSON|Mały po sprawdzeniu API|

## Mapa i odtworzenie

`src/core` i `app` obejmują podstawowe mechanizmy i uruchomienie, `ner`, `detection`, `masking` odpowiadają za rozpoznawanie i przekształcenia, `http`, `api`, `ops` obsługują transport, interfejsy i dashboard. Inwentaryzacja Git wykazała 81 plików w tests, 33 w docs, 35 skryptów i 8 workflow. Projekt zawiera schema, CMake, Conan i vcpkg.

```sh
cd /tmp/camo-audit-8bae235
R=/tmp/camo-release-8bae235
cmake -S . -B "$R" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$R" -j8
ctest --test-dir "$R" -j4 --output-on-failure
```

|Build|Zaliczone|Nieudane|Pominięte|Powtórka|
|---|---:|---:|---:|---|
|Release|202|2|1|Oba przeszły seryjnie i pięć razy równolegle|
|ASan+UBSan Debug|40|140|1|detection_regex odtwarza błąd samodzielnie|
|TSan|179|1|1|core_masking_detectors przeszedł w 100,75 s przy limicie 180 s|

Zestawy 205 i 181 różnią się liczebnością. Nie porównywać procentów jako miary jakości kodu. Apple Clang odrzucił `-fsanitize=memory` na tym celu (`msan.log`).

## A. Pamięć i poprawność C++

**A1 · Med** — `/opt/homebrew/include/absl/container/internal/raw_hash_set.h:948:54`. `asan-A-stack.log` pokazuje odczyt przez null na ścieżce `build_patterns → compile → RE2::PartialMatch → DFA::CachedState`. 129 komunikatów w 115 testach liczę raz. Skutek to przerwanie kontroli dalszych ścieżek. Nie ustalono, czy przyczyna leży w zależnościach, ich konfiguracji czy integracji. Sprawdzić zgodność nagłówków i bibliotek, przebudować RE2 i Abseil z jednolitą instrumentacją i powtórzyć test oraz cały zestaw.

```sh
export BOOST_TEST_CATCH_SYSTEM_ERRORS=no
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ctest --test-dir /tmp/camo-asan-8bae235 -R '^detection_regex$' --output-on-failure
UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=1 ctest --test-dir /tmp/camo-asan-8bae235 -j4 --timeout 60 --output-on-failure
```

Pierwszy przebieg przerwano po zawieszeniach przy obsłudze SIGABRT przez Boost.Test. Tabela obejmuje pełną powtórkę (`asan-summary.log`). Pozostałe 25 niepowodzeń to 12 wyjątków skryptów, 8 błędów skanowania i 5 testów formatów sekretów. Ich przyczyny pozostają otwarte. Pełny lokalny log zawiera fixture i nie trafił do ZIP.

## B. Współbieżność

`src/detection/detection_cache.cpp:99–158` zwalnia blokadę segmentu przed oczekiwaniem lub obliczeniem przy aktywnym `single_flight_`. Nie ustalono, czy inicjalizacja modeli jest współdzielona (`src/ner/model_loader.cpp:102–113`). TSan nie wypisał ostrzeżeń w przebiegu obejmującym cache i shutdown. Repro `BOOST_TEST_CATCH_SYSTEM_ERRORS=no ctest --test-dir /tmp/camo-tsan-8bae235 -j4 --timeout 90 --output-on-failure` i powtórka `-R '^core_masking_detectors$' --timeout 180` (`tsan-full.log`, `tsan-repeat.log`).

W Release zawiodły asercje `tests/transport.cpp:114–117,185–186` i `tests/discovery.cpp:524`. Powtórzenie `ctest --test-dir "$R" -R '^(core_transport_retry_observation|core_discovery_observability)$' -j2 --repeat until-fail:5` nie odtworzyło błędów. Zachować pomiary czasu przy kolejnych awariach. Brak dowodu wyścigu (`release-ctest.log`, `release-repeat.log`, `release-B-repeat.log`).

## C. Wartość testów

**C1 · Med** — `CMakeLists.txt:789–797`, `scripts/independent_eval.py:94–96,115–119`. Uruchomić `python3 scripts/independent_eval.py --binary "$R/camoai" --shard 1/8`. Powtórzyć przez `runpy` z podmienionym w pamięci `subprocess.run`, zwracającym `preview=input`, `rules={}`, `blocked=false` i zerowe `masked`, `redacted`, `regex_matches`. TP/FN zmienia się z 1/1 na 0/2, kod wyjścia pozostaje 0 (`mutation-33.log`). Zielony test potwierdza wykonanie skryptu, ale nie zatrzyma regresji recall. Dodać osobny test jakości z minimum TP i maksimum FP na stałym dev oraz kontrolę heldout przed wydaniem. W `ctest --test-dir "$R" --show-only=json-v1` żaden z 205 testów nie przekazywał `--split heldout`.

`ctest --test-dir "$R" -V -R '^(exact_spans|opt_in_gateway)$'` zaliczył pierwszy i pominął drugi. `scripts/exact_spans.py:42–65` sprawdza pięć przypadków, w tym Unicode, sąsiedztwo i niejednoznaczną rekonstrukcję. Nie potwierdzono aktywacji opt_in_gateway w CI.

## D. Detekcja i maskowanie

**D1 · High pod warunkiem wymaganej ochrony osób** — `tests/independent/dev.tsv:4`, `tests/independent/heldout.tsv:4–5`, `scripts/independent_eval.py:94–96`. W `D.log` wszystkie 24 oznaczone osoby pozostały w podglądzie. Przy takim wymaganiu odbiorca podglądu zobaczy dane, które powinny być ukryte. W badaniu `CAMOAI_CONFIG` było nieustawione. Skrypt dziedziczy konfigurację, aktywności NER nie potwierdzono. Ustalić wymagania profilu, jawnie wskazać model i próg recall dla `person`, powtórzyć ocenę z potwierdzonym stanem modelu i przy jego niedostępności.

```sh
for split in dev heldout; do
  env -u CAMOAI_CONFIG python3 scripts/independent_eval.py --binary "$R/camoai" --split "$split"
done
```

|Zbiór|TP|FP|FN|Precision|Recall|
|---|---:|---:|---:|---:|---:|
|dev|8|0|8|100%|50%|
|heldout|7|1|17|87,5%|29,2%|

Różnica granic dla e-maila z `heldout.tsv:13` nie oznaczała pozostawienia adresu w podglądzie. Syntetyczne PESEL, NIP i e-mail zamaskowano z prefiksem Unicode i bez. Małych zbiorów nie należy uogólniać na rzeczywisty ruch.

## E. Kontrole bezpieczeństwa i dostawy

**E1 · Low** — `Dockerfile:5,9–23,38,42–52`. Porównać obie deklaracje `FROM` i listy `apt` w tej rewizji. Ubuntu ma tag bez digestu, pakiety APT nie mają przypiętych wersji. Ponowne budowanie może rozwiązać inne zależności. Przypiąć digest i wersjonowane snapshoty APT z regularną aktualizacją. Statycznie potwierdzono UID 10001 i dziesięć wersji w `conanfile.txt:2–11`. Obrazu nie uruchamiano.

`ctest --test-dir "$R" -R '(tls|auth|proxy)' --output-on-failure` zaliczył 6/6, w tym tls_proxy i integration_gateway_auth (`E.log`). Zakres obejmował kontrole defensywne i istniejące testy. Nie przeprowadzano aktywnego wyszukiwania podatności, prób obejścia zabezpieczeń ani fuzzingu HTTP i JSON.

## F. Pomiary i koszt przetwarzania

`35-bench.log` i `35-cold.log` zawierają komendy i pomiary bez równoczesnej kompilacji. `tests/benchmark.cpp:143–155` używa jednego payloadu i powtarza parsowanie JSON bez NER. Dla 1024 B wykonano trzy serie po 2000 iteracji i 100 rozgrzewek. Poniżej mediana percentyli oraz osobny pomiar 100 uruchomień procesu na tryb.

|Tryb|p95 po rozgrzaniu|p99 po rozgrzaniu|p95 procesu|p99 procesu|
|---|---:|---:|---:|---:|
|Bez cache|58,1 µs|66,2 µs|67,33 ms|70,68 ms|
|Z cache|10,5 µs|11,0 µs|68,93 ms|84,27 ms|

Proces obejmuje start, jedną rozgrzewkę, iterację i zamknięcie, ponieważ `--warmup=0` jest odrzucane. Spadek mediany p99 o 83% dotyczy powtarzanego tekstu. Zakres p99 bez cache wynosił 62,5–84,7 µs. Proponowane progi ostrzegawcze dla mediany trzech serii na tej maszynie to 73 µs i 12,1 µs (+10%). Przed prognozą dla produkcji zmierzyć mieszane wejścia i odsetek trafień. `camo_detection_bench` w trybie combined wykazał 119 próbek bez wycieków lub błędów odtworzenia. `camo_source_bench` dał średnio 2,93 µs z cache i 33,70 µs bez. Nie porównywać z p50 proxy HTTP w `README.md:21–25`.

**F1 · Low** — `src/core/json.cpp:483,487`. Oba przeciążenia przyjmują `std::function` przez wartość i tylko odczytują callback. Przekazanie l-wartości tworzy kopię. Odtworzyć przez LLVM 23 `clang-tidy -p "$R" -checks='-*,performance-unnecessary-value-param' src/core/json.cpp`. Rozważyć `const&` po ocenie zgodności API i semantyki wywołania. Nie mierzono czasu tej kopii. Dla sześciu plików JSON, HTTP i cache clang-tidy zgłosił 37 ostrzeżeń, cppcheck 23. Ostrzeżenia nie są liczbą defektów. Komendy i pełne wyniki lokalnie w `/tmp/camo-results-8bae235/{static-commands,clang-tidy-llvm,cppcheck}.log`.

## G. Architektura i utrzymanie

**G1 · Med** — `README.md:7`, `.github/workflows/ci.yml:28–85`. `yq '.jobs.build.strategy.matrix.include[].os' .github/workflows/ci.yml` pokazuje osiem konfiguracji Linux. Wyłączone zadania macOS pozostawiają główną macierz bez kontroli platformy z A1. Przywrócić przynajmniej macOS arm64 z detection_regex i kontrolą sanitizerów po udostępnieniu runnera.

**G2 · Low** — `src/ops/dashboard/dashboard.js:3–8,600–619`. Porównać `paths[5]` i `tab===5` dla rekomendacji. Zmiana kolejności wymaga równoczesnej aktualizacji adresów i wyboru renderera. Zebrać nazwę, ścieżkę i renderer w jednym opisie zakładki i sprawdzić mapowanie testem.

`git ls-files 'build-*/*'` nie wykazał śledzonych artefaktów. `TODO.private.md` nie występuje w rewizji i podlega `.gitignore:6`. Graf zawierał lokalne zależności cmake-build-debug, więc liczba cykli aplikacji pozostaje nieustalona. Sam cykl wywołań dashboardu nie dowodzi nieskończonej rekurencji.

## H. Zachowanie operacyjne i granice wniosków

`ctest --test-dir "$R" -R '(observ|degrad|fallback|contract|limit|determin|health|schema|retry|metric)'` zaliczył 23/23 (`H.log`). Trzy uruchomienia heldout dały identyczne skróty wyników zbiorczych (`H-determinism.log`). To kontrola jednego buildu. Nie symulowano osobno awarii OCR i modelu. Testy właściwości i maskowania przeszły. Nie wykonano pełnego fuzzingu tekstu, pomiaru pokrycia gałęzi, profilowania alokacji, porównania SIMD i scalar, Linux i ANE ani oceny produkcyjnych PII. Przegląd kodu, komentarzy, CI i testów był wyrywkowy. Brak patchy oznacza brak pomiaru po zmianach.

## Szybkie działania

1. Zapisać konfigurację i stan NER przy każdej ewaluacji, powtórzyć D1 i włączyć oddzielny próg jakości dev z C1.
2. Odtworzyć A1 w jednolitym środowisku zależności. Następnie osobno rozliczyć pozostałe 25 niepowodzeń.
3. Raportować pominięcia CTest osobno i utrzymać pomiar mediany p99 dla stałego obciążenia.

## Decyzje architektoniczne

- Które profile gwarantują ochronę nazw osób i jak powinny się zachować bez modelu?
- Jak zapewnić macOS arm64 w CI oraz jednolite wersje i instrumentację zależności?
- Jakie proporcje powtarzalnych i nowych danych mają wyznaczać budżet opóźnień proxy?
