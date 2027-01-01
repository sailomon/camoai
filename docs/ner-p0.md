# Eksperymenty P0 z MiniLM

Historyczny raport P0. Opisane tu flagi i opcja `--enabled` testów dotyczą wersji `063bf9e`. Obecnie używamy [overlapu 0,65](ner-overlap.md) i agregacji ID. Merge poprawia F2, ale traci wcześniej chronione bajty. Agregacja ID przynosi niewielki zysk i nie rozwiązuje przypadku z ABC na pozycji 380.

## Metoda

Punkt odniesienia `14052e4` obejmuje `e8fb67d`. Każdy wariant używa natywnego `build/camo_exact_spans` z `CAMOAI_CONFIG` ustawionym na `../pii-ner/camoai-{privaite-ft,pii-minilm-v7,pii-minilm-v9,pii-minilm-v10}-ane.json`. Pierwszy to upstream z backendem auto i fallbackiem CPU, pozostałe to epoch3 na ANE. Nie wymuszano backendu dla upstream. Okno 256 obejmuje 254 tokeny treści, krok 190, overlap 64. Eksperymenty korzystają z istniejących wyników okien. Nie dodają wywołań modelu. Zmieniony wynik może wpływać na istniejący recheck.

W każdej próbie jeden proces otrzymał po jednym łańcuchu JSON na wiersz dla 1607 dokumentów z ośmiu korpusów `privaite-bench` w kolejności alfabetycznej, bez `structured`. Do zakresów natywnych dodano sumę zakresów `reports/v2/bench/regex_spans.jsonl` po ID, mapując pozycje znakowe na bajty przez skumulowane długości UTF-8. Do `pbench.score.score_doc` przekazano granice znakowe po odwrotnym mapowaniu. Wskaźniki wyliczono z `metrics_from_sums(as_matrix(scores).sum(axis=0))` dla każdego korpusu. Średnie makro według `eval_v2_bench.py` obejmują 8 korpusów dla recall i protected_direct (PD), 7 z pełnymi adnotacjami dla precision, F1 i F2 (bez piilo). F1 liczono przed uśrednieniem. FP to liczba zamaskowanych niebiałych znaków poza adnotacjami we wszystkich dokumentach, więc zawiera też możliwe braki anotacji. Utrata to liczba bajtów ze zbioru bazowego, których nie ma w danym wariancie, bez kompensowania zyskami. Czas w sekundach obejmuje start procesu, I/O i odczyt wyników, bez scoringu. Pojedyncze przebiegi bez randomizacji nie pozwalają przypisać różnic czasu samemu algorytmowi. Powtórzenie bazowego upstream po przywróceniu standardowej kompilacji zajęło 37.46 s wobec 31.11 s przy identycznym pokryciu bajtów.

`off` wyłącza tylko `recheck.enabled` w konfiguracji modelu. `base` ma recheck włączony, podobnie jak `M` (merge), `I` (agregacja ID) i `M+I`. Kolumna N podaje liczbę w pełni chronionych encji direct z 4696.

|Model|Tryb|P|R|F1|F2|PD|N|FP|Utrata|s|
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|upstream|off|.86645|.71269|.75212|.71145|.94243|4486|19115|642|27.68|
|upstream|base|.86558|.71435|.75287|.71255|.94519|4494|19440|0|31.11|
|upstream|M|.86231|.71578|.75311|.71371|.94590|4497|20087|0|29.06|
|upstream|I|.86524|.71476|.75269|.71249|.94572|4496|19465|0|35.42|
|upstream|M+I|.86198|.71619|.75293|.71365|.94643|4499|20112|0|35.11|
|v7|off|.84952|.71135|.72678|.69498|.93147|4430|19337|196|23.14|
|v7|base|.84946|.71215|.72730|.69573|.93298|4437|19378|0|30.65|
|v7|M|.84594|.71440|.72848|.69784|.93527|4444|20003|10|32.41|
|v7|I|.84959|.71259|.72754|.69609|.93351|4438|19382|0|36.25|
|v7|M+I|.84607|.71484|.72872|.69820|.93580|4445|20007|10|35.70|
|v9|off|.85640|.70562|.72843|.69301|.93253|4442|18197|76|28.14|
|v9|base|.85644|.70619|.72862|.69321|.93363|4446|18210|0|30.94|
|v9|M|.85353|.70853|.72875|.69414|.93542|4451|18745|14|28.52|
|v9|I|.85632|.70623|.72854|.69320|.93363|4446|18227|0|34.86|
|v9|M+I|.85347|.70858|.72873|.69416|.93542|4451|18754|14|36.12|
|v10|off|.85863|.70935|.73010|.69508|.93026|4430|17866|682|31.26|
|v10|base|.85803|.71090|.73063|.69581|.93234|4437|18023|0|31.81|
|v10|M|.85563|.71251|.73097|.69682|.93411|4443|18653|20|33.74|
|v10|I|.85797|.71098|.73062|.69585|.93305|4439|18034|0|38.00|
|v10|M+I|.85558|.71259|.73096|.69687|.93482|4445|18664|20|31.03|

## Gdzie znika sygnał

`57081ac` dodaje makro kompilacji `CAMOAI_TEST_NER_DISTRIBUTION`. W kompilacji diagnostycznej stderr zawiera długość, początek okna, indeks tokenu, zakres bajtów i prawdopodobieństwa przed odcięciem. Do analizy używano osobnych procesów dla dokumentów, bez współdzielenia cache między nimi. Ślad obejmuje również pomocnicze okna, więc filtrowano po długości głównej sekwencji. To diagnostyka próbek, nie pełne rozkłady dla wszystkich 1607 dokumentów.

`tests/ner_seam_probe.py` przyjmuje binarkę i konfigurację. Kontroluje tokenizerem 650 tokenów i indeks 380 dla ABC po 376 powtórzeniach `a `. W oknach od 190 i 380 wygrywa O na wszystkich czterech tokenach identyfikatora. Poniżej percentyle P(O) dla 107 obserwacji token–okno na ID w 15 pozycjach. Ostatnie kolumny to p90 sumy RECORD_ID i GOV_ID osobno dla B i I. Modele mają BIO, bez E i S.

|Model|p10|p50|p90|B|I|
|---|---:|---:|---:|---:|---:|
|upstream|.858|.975|.992|.017|.129|
|v7|.946|.951|.954|.006|.009|
|v9|.991|.991|.992|.001|.001|
|v10|.953|.954|.956|.004|.004|

W upstream cztery wskazania nie-O na ID osiągnęły 0.5 i wszystkie wypadły przy cięciu w połowie. W pozostałych modelach takich wskazań było zero. W kontroli `Test: abc.` żadne z 47 wskazań na model nie przekroczyło progu dla nie-O. Dla John Smith w każdym modelu 43/43 przekroczyły próg, 30 pozostało po usunięciu powtórzeń i wszystkie 15 nazwisk zamaskowano. Wstępny ślad dla kontroli i adresu używał stałego dopełnienia, końcowy test dopasowuje długość każdego tekstu tokenizerem.

Przy dokładnie 650 tokenach baza i I dały 0/15 pełnych ID we wszystkich modelach. M i M+I odzyskały tylko upstream przy prefiksie 189. Dla Lipowej 12 upstream przeszedł z 1/15 na 2/15 dzięki M, pozostałe modele miały 0/15. Przy prefiksie 376 numer domu ma P(O) 0.791–0.970 w pierwszym i 0.957–0.999 w drugim oknie. Upstream, v9 i v10 maskują samą nazwę ulicy jako LOCATION. V7 zaczyna od B-LOCATION 0.476. Osobna kontrola CPU `build-assets/privaite/model_int8.onnx` w standardowej kompilacji dała ID 15/15 i adres 0/15.

Dla każdej klasy i modelu wybrano dokument poniżej 4000 znaków z największą liczbą całkowicie pominiętych encji tej klasy bez recheck. W kolejności upstream, v7, v9, v10 na niepokrytych tokenach RECORD_ID było 102/88/98/100 obserwacji okien. Mediany P(O) wyniosły .670/.529/.948/.758, mediany największej klasy nie-O .183/.174/.018/.109. Próg osiągnęło 2/8/7/11 wskazań nie-O, po odtworzeniu cięcia pozostało 0/3/0/2. Wszystkie pięć to I-OTHER z akcją allow. W próbkach PERSON mediany P(O) wyniosły .668/.954/.991/.955. Nie ma podstaw do przypisywania tych błędów samemu dekoderowi.

## Ryzyko i testy

`838158b` włącza M wyłącznie po zdefiniowaniu `CAMOAI_EXPERIMENT_ENTITY_MERGE` dla `bert_detect.cpp`. Szuka cięcia poza aktywną encją w obu oknach i zachowuje aktywne etykiety. Przy konflikcie może pozostać cięcie pośrodku. Zachowanie etykiet nie gwarantuje identycznego wyniku po dekodowaniu. V7 traci 2 bajty LOCATION i 8 poza adnotacjami, v9 traci 14 PERSON, v10 traci 20 poza adnotacjami. Po ponowieniu wyłącznie tych dokumentów bez recheck powtórzyły się straty 8/14/0 bajtów. Żadna wcześniej w pełni chroniona encja direct nie utraciła pełnego pokrycia. M odzyskał 2 PERSON i ADDRESS w upstream, 6 PERSON i ADDRESS w v7, 4 PERSON i CONTACT w v9, po 2 CONTACT, PERSON i RECORD_ID w v10.

`1527ee2` włącza I przez `CAMOAI_EXPERIMENT_ID_MASS` dla `bert_inference.cpp`. Sumuje głosy tylko przy zwycięstwie jednej z klas ID poniżej progu, identycznym B/I/E/S, zgodnym progu, zgodnym mask lub redact i braku wyjątków. O, allow i block nie są przekwalifikowywane. `tests/ner_id_mass.py` przyjmuje binarkę, konfigurację i opcjonalne `--enabled`. Tworzy tymczasowy model ONNX i sprawdza 16 kombinacji akcji i granic. I odzyskała RECORD_ID i SECRET w upstream, NETWORK_ID w v7 i dwa GOV_ID w v10. Są to typy referencyjne z oceny pokrycia, nie przewidywane etykiety. V9 nie odzyskał pełnej encji. Wszystkie flagi należy pozostawić wyłączone w standardowej kompilacji.
