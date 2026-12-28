# Audyt uzupełniający camoai — inspekcja statyczna

**Najważniejsze zalecenie** — przed wykorzystaniem nowych progów jakości przy wydaniu oddzielić ocenę pokrycia tekstu od oceny klasy encji. Obecny sposób rekonstrukcji potrafi ukarać poprawne maskowanie i jednocześnie zaliczyć błędną etykietę. Samo dodanie testów do CTest nie usuwa tej rozbieżności.

## Zakres i wersja

12 kolejnych, osobnych wątków. Wyłącznie inspekcja kodu i stanu Git, bez kompilacji, testów, benchmarków i profilowania. Przykłady to ręczne przejścia przez logikę, a nie wyniki uruchomień. Poprzedni raport `AUDIT_REPORT.md` dotyczy czystego `8bae23585c877f46caf1b38154c8c2227c4cc2ff`. Tu uwzględniono także lokalne zmiany w głównym katalogu, aby ocenić nowe kontrole. HEAD pozostał ten sam. Katalog był współdzielony, więc numery wierszy odnoszą się do momentu inspekcji. Poniższe identyfikatory `git hash-object` z końca przeglądu pomagają porównać wersje. Same obiekty nie zostały zapisane w Git przez audyt.

|Plik lokalny|Identyfikator treści|
|---|---|
|`CMakeLists.txt`|`613074dab9e938b7f637f2d2d576c08913f9dad8`|
|`scripts/independent_eval.py`|`2b94f6173d045c292ef9e2e47d7c62fb8986784c`|
|`src/app/offline.hpp`|`5f0e6349288884baccea28b2818a201423e7ae4d`|
|`tests/sanitizer_deps.cmake`|`1c554eeae5f3350c19355fd5cf2cc633bdff7c6a`|
|`tests/test_independent_quality.py`|`006c66b2dfc3aab3fa64a98f374e4ff4affc28d2`|

## Ranking nowych ustaleń

Brak nowych potwierdzonych Critical lub High w tym zakresie. Poziom dotyczy wpływu na decyzje o jakości i utrzymanie. S3–S6 to ograniczenia kontroli, prezentacji lub kosztu kodu. Nie wykazano awarii produkcyjnej.

|Priorytet|ID|Co może pójść źle|Wysiłek|
|---|---|---|---|
|Med|S1|Precision jednej klasy zależy od błędów innej, błędna etykieta może dać TP|Średni|
|Med|S2|Dwa poprawne sąsiednie zakresy mogą zostać ocenione jako jeden błędny|Średni|
|Low|S3|Kontrola instrumentacji zależy od obecności bazy kompilacji|Mały|
|Low|S4|Brak wartości uptime wygląda jak restart|Mały|
|Low|S5|Czas transferów nie obejmuje przerw między próbami|Mały|
|Low|S6|Resolver kopiuje obiekty w każdej iteracji po sortowaniu|Mały po ustaleniu testów równoważności|

## 1–2. NER offline i inicjalizacja modeli

`src/app/offline.hpp:66–72,91–106,112–126` — `--config` ma pierwszeństwo przed `CAMOAI_CONFIG`. Przed skanowaniem `ner_enabled` odzwierciedla obecność `cfg.detection.detector`. Błąd konfiguracji zwraca kod 2. Z samej flagi nie wynika, czy wykonano inferencję i czy model obsługuje `person`.

`src/ner/ner.cpp:60–94` — loader obsługuje pojedynczą konfigurację albo 1–16 nazwanych modeli. Jawne włączenie NER w buildzie bez ONNX rzuca wyjątek. Wyjątek jednego loadera przerywa inicjalizację zestawu. Nie ustalono zachowania dla każdego rodzaju brakującego pliku ani domyślnego profilu po pominięciu sekcji `ner`.

**Status D1** — historyczne 24/24 widocznych nazw osób nadal wymagają sprawdzenia w jawnym profilu. Nie przenoszę tego wyniku na obecne zmiany. Przy następnej walidacji rozdzielić brak konfiguracji, brak ONNX, błąd jednego z dwóch modeli i poprawną inferencję. Dla każdej sytuacji zapisać stan inicjalizacji, obsługiwane klasy i fakt wykonania inferencji bez zapisywania tekstu wejściowego.

## 3. S1 · Med — miary według klas

**Dowód** — `scripts/independent_eval.py:119–145` porównuje granice bez wymagania zgodności przewidywanej klasy. Każdy dodatkowy zakres obciąża FP obu klas. `tests/test_independent_quality.py:17–20,121–139` używa progów jakości, w tym warunkowych progów dla osób.

**Przejście ręczne** — przy ośmiu poprawnie wykrytych osobach i jednym nadmiarowym wykryciu e-maila precision dla osób wynosi 8/9, czyli 88,9% zamiast 100%. To wystarczy do zejścia poniżej 90%, gdy aktywny jest próg dla osób. W drugą stronę zamiana etykiety przy zachowaniu granic może nadal dać TP.

**Skutek i poprawka** — ocena wydania zależy od błędów niezwiązanych z daną klasą. Przy dostępnych etykietach dopasowywać jeden do jednego po początku, końcu i klasie. Przy błędnej etykiecie doliczyć FN rzeczywistej klasy i FP przewidywanej. Jeżeli `preview` nie niesie klasy, raportować pokrycie i dokładność granic bez deklarowania precision klasyfikacji.

## 4–6. S2 · Med — granice w Pythonie i C++

**Dowód** — `src/masking/masking.cpp:130–183` odrzuca puste zakresy, zachowuje sąsiednie i scala nakładające się. `[0,4)` i `[3,6)` tworzą `[0,6)`. Priorytet obejmuje kolejno `block`, `redact`, brak `flag`, pewność, źródło, dalszy koniec i leksykograficznie mniejszą grupę. Po scaleniu `block` i `redact` stosują OR, `flag` stosuje AND. Maksymalna pewność może pochodzić z innego źródła niż wybrana etykieta. Warto ustalić, czy oznacza pewność całego regionu czy konkretnej klasy.

`src/masking/masking.cpp:669–698,749–790` — `block` przerywa operację, `flag` zachowuje tekst, `redact` wstawia `[REDACTED]`, `mask` wstawia token. Dwa sąsiednie maskowania mogą dać dwa tokeny bez separatora. `scripts/camoai_pbench.py:145–150,204–216` scala sąsiednie tokeny przed ustaleniem liczby wariantów. `scripts/independent_eval.py:119–145` ocenia potem dokładne granice.

**Przejście ręczne** — dla `ŻanJan` z dwiema sąsiednimi maskami zakresy UTF-8 w bajtach to `[0,4)` i `[4,7)`. W punktach kodowych to `[0,3)` i `[3,6)`. Rekonstrukcja może zwrócić `[0,6)` z `ambiguous=False`, czyli 2 FN i 1 FP przy pełnym zamaskowaniu. Rozbieżność dotyczy ewaluacji. Nie wykazuje ujawnienia PII.

**Poprawka** — w testach skorzystać z `CAMOAI_TEST_SPANS` (`src/masking/masking.cpp:781–787`). Przeliczać jednostki raz i sprawdzać granice znaków UTF-8. Dla danych dostępnych wyłącznie w formie `preview` oznaczać scalone grupy i osobno liczyć pokrycie znaków. Zachować przykłady z sąsiedztwem, nakładaniem i prefiksem wielobajtowym jako trzy odrębne przypadki.

## 7. S4 · Low — prezentacja uptime

`src/ops/management.cpp:373–375` zwraca `uptime_seconds`. `src/ops/dashboard/dashboard.js:20–21` stosuje `Number(seconds)||0`. Dla brakującego pola, tekstu nienumerycznego i rzeczywistego zera wynik wygląda jak „Up 0s”. Aktualne strony kontraktu są zgodne, ale po zmianie schematu operator może uznać brak danych za restart. Sprawdzać obecność i skończoną, nieujemną wartość liczbową. Dla niepoprawnego pola pokazywać „brak danych”.

## 8. S5 · Low — czas obsługi ponowień

`src/http/transport.cpp:338–339,357–369,386–406` ustawia timeout dla każdej próby. Niestrumieniowe `models` przy kolejnych 5xx może wykonać cztery próby. `upstream_ms` sumuje transfery, bez przerw 200 + 400 + 800 = 1400 ms. To suma z kodu. Nie wykonano pomiaru ani nie potwierdzono nadrzędnego limitu całej operacji. Operator interpretujący tę metrykę jako pełny czas obsługi pominie przerwy. Zachować znaczenie istniejącej metryki, udokumentować zakres timeoutu i osobno pokazać liczbę prób oraz czas przerw.

## 9. Wyjątki w cache

`src/detection/detection_cache.cpp:111–160` zwalnia blokadę przed `compute()` i `result.get()`. Wyjątek producenta trafia przez `set_exception` do oczekujących. Usunięcie wpisu umożliwia ponowienie dla tego samego klucza. Oczekiwanie nie ma lokalnego timeoutu. Nie ustalono, czy zamknięcie usługi zapewnia anulowanie wyżej. Nie klasyfikuję tego jako deadlock. Przyszły test powinien zsynchronizować producenta i kilku oczekujących, wymusić wyjątek, sprawdzić wynik wszystkich oczekujących i ponowne obliczenie. Drugi przypadek powinien obejmować shutdown podczas obliczenia.

## 10–11. S3 · Low — zależności i rejestracja testów

`CMakeLists.txt:189–203,601–603` wymusza wspólny build RE2 i Abseil dla sanitizerów oraz rejestruje `sanitizer_dependencies` przy `BUILD_TESTING=ON`. `tests/sanitizer_deps.cmake:24–43,74–96` odrzuca systemowe zależności w tej konfiguracji i sprawdza nagłówki. Gdy brakuje `compile_commands.json`, skrypt może przejść bez sprawdzenia flag `-fsanitize` i ścieżek z poleceń kompilacji. To warunkowa luka w kontroli. Nie wykazano, że występuje w obecnym CI. W zadaniu wymagającym pełnej weryfikacji wymagać bazy kompilacji, a w innych jawnie pokazywać pominięcie.

**Status A1** — nowa konfiguracja ogranicza ryzyko mieszania zależności. Nie ma jeszcze w tym audycie wyniku ponownego uruchomienia `detection_regex` ani wyjaśnienia pozostałych 25 niepowodzeń.

**Status C1** — `CMakeLists.txt:833–834,881–888,1086–1088` po wykryciu `python3` rejestruje `independent_quality_dev` oraz `independent_quality_heldout` z limitem 300 s. Nowa kontrola odrzuca całkowity brak detekcji. Pusty shard wywołuje wyjątek, zerowe mianowniki dają `None`. Rejestracja nie wymaga jawnie NER, a `scripts/independent_eval.py:84` przewiduje `expect_ner=None`. Warto rozdzielić zadania dla profilu podstawowego i profilu z wymaganym NER. `opt_in_gateway` przeniesiono poza CTest do ręcznej próby zewnętrznej. Poprzednie liczebności CTest nie opisują bieżącej konfiguracji.

## 12. S6 · Low — kopie podczas scalania

`src/masking/masking.cpp:162–182` rezerwuje drugi wektor na wszystkie detekcje. `for (auto span : spans)` kopiuje element, następnie `push_back(span)` albo `Detection preferred` tworzy kolejną kopię. Dla n poprawnych zakresów po sortowaniu widać 2n kopii na poziomie źródła. Nie wynika z tego liczba alokacji, koszt po optymalizacji ani udział w czasie żądania. Rozważyć iterację przez referencję i przenoszenie zachowanych elementów dopiero po zabezpieczeniu testami remisu, źródła, grupy, pewności i kombinacji akcji. Optymalizacja ma niższy priorytet niż S1 i S2.

## Kolejność dalszych działań

1. Uzgodnić jednostkę offsetów i definicję trafienia. Dodać przypadki S1 i S2 do testów ewaluatora.
2. Rozdzielić profile NER i potwierdzać wykonanie inferencji. Zapewnić widoczność pominiętych kontroli S3.
3. Wyjaśnić operatorom brak uptime i zakres `upstream_ms`. Weryfikację dynamiczną A1, D1 oraz cache zostawić na okres mniejszego obciążenia.

## Pytania wymagające decyzji na końcu audytu

1. Czy ochrona `person` jest obowiązkowa w profilu domyślnym, czy tylko w nazwanym profilu NER? Czy brak wymaganego modelu ma przerywać start?
2. Czy kryterium wydania wymaga poprawnej klasy i dokładnych granic, pełnego pokrycia znaków, czy obu wyników oddzielnie? Rekomenduję dwa niezależne wyniki.
3. Czy obowiązuje wspólny limit czasu całej operacji wraz z retry i oczekiwaniem na cache? Jeśli tak, jaka jest jego wartość i oczekiwane zachowanie podczas shutdown?
