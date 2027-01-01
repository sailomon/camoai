# Dodawanie encji z nakładających się okien MiniLM

Standardowa kompilacja używa progu 0,65 dla dodatkowych encji oraz agregacji RECORD_ID i GOV_ID. Usunięto wariant M przesuwający cięcie. Kod w `src/ner/bert_detect.cpp` zostawia cięcie w połowie, dekodowanie, recheck i odzyskiwanie powtórzeń bez zmian. Dopiero do posortowanego wyniku dodaje rozłączne zakresy. Nie uruchamia modelu ani nie zmienia listy fragmentów do rechecku. Zachowanie bazowych detekcji jest własnością tego etapu. Dalej w potoku pokrycie trzeba sprawdzać na wyniku końcowym.

Kandydat musi zaczynać się od B lub S, zawierać tylko zgodne kontynuacje I, mieścić się wewnątrz wspólnego zakresu i kończyć przed nieaktywnym tokenem. Obie granice muszą wypadać poza wnętrzem słowa. Obowiązuje minimum prawdopodobieństwa po tokenach, ta sama akcja mask lub redact i brak sprzecznej aktywnej etykiety w drugim oknie. Brak aktywności drugiego okna nie jest potwierdzeniem. Kandydat nie może zmieniać zakresu ani akcji już zaakceptowanych detekcji. To konserwatywny wariant dla BIO z P0. Pomija między innymi ciągi zakończone E, stykające się encje i częściowo pokryte identyfikatory.

## Standardowy wariant z agregacją ID

Porównanie z bazą `063bf9e` na 1607 dokumentach ner_regex według [P0](ner-p0.md), z recheckiem i progiem bazowym 0,50. W każdym modelu zachowano wszystkie maskowane bajty bazy i samego overlapu, także przed dodaniem regexów. To wynik na tym zbiorze. Na 109 dokumentach bez adnotacji przybyły tylko 4 znaki FP w v7. W v9 sama agregacja dodała 17 znaków FP bez zysku pełnych encji direct.

|Model|P|R|F1|F2|PD|N|FP|Δ N względem bazy|Δ FP względem bazy|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|upstream|.864781|.715038|.752870|.712774|.945720|4496|19595|+2|+155|
|v7|.849394|.713405|.728186|.696919|.935269|4443|19448|+6|+70|
|v9|.855631|.707859|.728868|.693747|.934721|4449|18366|+3|+156|
|v10|.857397|.711228|.730678|.696064|.933509|4442|18254|+5|+231|

## Diagnoza przesuwania cięcia

W `838158b` zysk to liczba dodatkowych aktywnych tokenów. Nie ma wymogu mocnego początku B ani wysokiej pewności całego ciągu. Dekoder otwiera encję nawet dla samotnego I. Zmiana granic wpływa też na potwierdzenia PERSON i recheck. W kolejności upstream, v7, v9, v10 pojawiło się 647, 633, 535 i 650 nowych niebiałych znaków FP. Z tego 0, 0, 0 i 28 wypadało poza wspólnymi tokenami okien według offsetów tokenizera. Utrata części starych FP obniża przyrost netto.

Poniżej indeksy dokumentów od zera w kolejności [P0](ner-p0.md) i półotwarte zakresy bajtów UTF-8. Nie zapisujemy treści próbek.

- V7, piilo 999. Znika `[2845,2853)`, pojawia się `[2841,2844)`. Drugi egzemplarz utraconego fragmentu pozostaje. W tab 1550 znika `[924,926)` LOCATION między dwiema maskami. Bez rechecku pozostaje tylko pierwsza strata.
- V9, tab 1523. Znika ten sam fragment PERSON w `[7791,7798)` i `[8086,8093)`. Oba leżą poza overlapem. W dwóch innych wystąpieniach przy 7501 i 7863 dwie osobne maski stają się jedną. Wynik jest zgodny ze zmianą odzyskiwania powtórzeń, bez rechecku strata pozostaje. Same końcowe zakresy nie identyfikują jednoznacznie wewnętrznej funkcji odpowiedzialnej za zmianę.
- V10, mapa 454. Znikają `[1985,1995)` i `[2143,2153)` poza adnotacjami, dwa dalsze wystąpienia zostają. Bez rechecku strata znika.

## Pomiar

Ponowne przebiegi `build/camo_exact_spans` z `CAMOAI_CONFIG`, po 1607 dokumentów ner_regex na model i wariant. Dane, konwersja UTF-8, `pbench.score`, makro i definicje kolumn jak w [P0](ner-p0.md). Recheck włączony, agregacja ID wyłączona. B oznacza bazę, M przesuwanie cięcia, S i T dodawanie encji z minimum 0,80 i 0,65. Zmiana dotyczy tylko dodatkowych kandydatów. Nie kalibrowano progów bazowych na zbiorze testowym. Czasy obejmują proces i I/O. Pomiary pojedyncze, częściowo równoległe z testami, nie rozstrzygają o przyspieszeniu.

|Model|Tryb|P|R|F1|F2|PD|N|FP|Utrata|s|
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|upstream|B|.86558|.71435|.75287|.71255|.94519|4494|19440|0|30.48|
|upstream|M|.86231|.71578|.75311|.71371|.94590|4497|20087|0|27.30|
|upstream|S|.86557|.71456|.75308|.71278|.94519|4494|19470|0|30.02|
|v7|B|.84946|.71215|.72730|.69573|.93298|4437|19378|0|36.63|
|v7|M|.84594|.71440|.72848|.69784|.93527|4444|20003|10|27.99|
|v7|S|.84937|.71237|.72752|.69597|.93368|4439|19399|0|22.89|
|v9|B|.85644|.70619|.72862|.69321|.93363|4446|18210|0|28.72|
|v9|M|.85353|.70853|.72875|.69414|.93542|4451|18745|14|27.51|
|v9|S|.85606|.70659|.72886|.69359|.93398|4447|18261|0|25.26|
|v10|B|.85803|.71090|.73063|.69581|.93234|4437|18023|0|34.69|
|v10|M|.85563|.71251|.73097|.69682|.93411|4443|18653|20|28.19|
|v10|S|.85785|.71091|.73061|.69582|.93234|4437|18110|0|25.67|
|upstream|T|.86512|.71463|.75305|.71283|.94519|4494|19570|0|21.93|
|v7|T|.84926|.71297|.72795|.69656|.93474|4442|19444|0|24.02|
|v9|T|.85575|.70781|.72894|.69376|.93472|4449|18349|0|33.54|
|v10|T|.85745|.71115|.73069|.69602|.93280|4440|18243|0|28.99|

## Wybór wariantu

W kodzie eksperymentalnym pozostaje T. W każdym modelu poprawia R, F1 i F2 względem B. Zachowuje około 39% przyrostu recall M liczonego średnio po modelach. Dodatkowe FP netto sumują się do 555 wobec 2437 w M i 189 w S. S odzyskał 3 pełne PERSON. T odzyskał 5 PERSON w v7, 2 PERSON i CONTACT w v9 oraz 2 RECORD_ID i PERSON w v10. To 11 dodatkowych pełnych pokryć wobec 21 w M, licząc każdy model osobno. Upstream nie odzyskał pełnej encji direct. W v10 18 nowych znaków FP w S i T wypada poza wspólnymi tokenami. Brak użycia kandydatów przez `PersonEvidence` nie wyklucza efektów dalszego przetwarzania.

S i T nie tracą ani bajtu w żadnej klasie ani poza adnotacjami, również przed dołączeniem regexów. Powtórzenie czterech dokumentów bez rechecku daje straty 8, 0, 14 i 0 w M oraz same zera w S i T. To obserwacja na tym zbiorze. Wybór między progami na tych samych danych wymaga niezależnej walidacji przed wdrożeniem.

`tests/ner_seam_probe.py` przy 650 tokenach daje we wszystkich wariantach i modelach John Smith 15/15 oraz negatyw abc 0/15. Upstream odzyskuje ABC w M i T tylko przy prefiksie 189. Lipowa 12 ma 2/15 w M i 1/15 w B, S i T. Inne modele mają 0/15 dla ID i adresu. Na pozycji 380 nadal brak aktywnej encji ID do rozszerzenia w obu oknach. Nie dodano rozszerzania granic ani zmian polityki.

Uruchom `../pii-ner/.venv/bin/python tests/ner_overlap_spans.py build/camo_exact_spans ../pii-ner/camoai-privaite-ft-ane.json` oraz analogicznie `tests/ner_id_mass.py` dla standardowej kompilacji. Test tworzy tymczasowy model ONNX, sprawdza obie strony cięcia, mask i redact, konflikt aktywnych klas, allow, osierocone I, słabą kontynuację i brzeg okna. Historyczne warianty z tabeli można odtworzyć na `063bf9e`.
