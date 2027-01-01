# Kalibracja bazowych progów MiniLM

Zostawiamy 0,50 i recheck. Oba profile zmienione przez kalibrację poprawiają recall i F2, ale tracą wcześniej maskowane bajty. Nie włączamy ich domyślnie. Eksperyment podaje `ner.models.privaite.thresholds` przez tymczasowy `CAMOAI_CONFIG`. Natywna baza `44b8339`, skrypty `05057dc` i `46e5bcc`, privaite-bench `4d43921`. Bez [merge’a](ner-overlap.md), agregacji ID i zmian granic.

## Wybór przed oceną

Z `../pii-ner/data/v8/val` pobrano po 100 pierwszych kwalifikujących się rekordów gretel_en, gretel_fin, nemotron, openpii i structured_synth. Ten ostatni występuje tylko w kalibracji. Tokenizer v7 musi po dekodowaniu odtworzyć wszystkie identyfikatory treści (minimum 12, bez ignorowanych etykiet). Wykluczono powtórzenia sekwencji tokenów i dokumenty benchmarku. Żaden z 500 tekstów po usunięciu białych znaków i zamianie na małe litery nie wystąpił w tekście testowym. Wspólne szablony są możliwe. To rozdział do strojenia progów, bez audytu treningu wag. Odtworzone teksty i etykiety BIO nie oddają wszystkich szczegółów oryginału.

Liczby dokumentów z klasą to PERSON 239, CONTACT 203, RECORD_ID 168, ADDRESS 165, GOV_ID 163, LOCATION 149, FINANCIAL 127, ORGANIZATION 125, DATE_OF_BIRTH 95, SECRET 69, NETWORK_ID 59. Dla każdej klasy i modelu zmieniano tylko jeden próg względem 0,50 w kolejności 0,45, 0,35, 0,25, 0,60. Razem 176 zmian. Natywny recheck działał w każdym przebiegu. Kalibracja ocenia pokrycie znaków klas mask/redact bez regexów. Wymaga minimum 15 dokumentów z klasą, nowych trafień na jej adnotacjach w minimum dwóch dokumentach i zachowania całego bazowego pokrycia, w tym spacji. Maksymalizuje dodatni przyrost liczby trafionych niebiałych znaków pomniejszony o dwukrotność dodatniego przyrostu FP. Remis wygrywa pierwsza wartość. Po połączeniu ponownie sprawdza pokrycie i bilans. To konserwatywna heurystyka, bez optymalizacji na wynikach testu.

|Model|Wybrane odstępstwa od 0,50|Trafienia baza → profil|FP baza → profil|
|---|---|---:|---:|
|upstream|LOCATION 0,35 i RECORD_ID 0,25|30045 → 30083|1642 → 1642|
|v7|LOCATION 0,45|30953 → 30976|1419 → 1420|
|v9|brak|30977 → 30977|1451 → 1451|
|v10|brak|31077 → 31077|1429 → 1429|

## Test ner_regex

Pełne 1607 dokumentów, UTF-8, regexy, `pbench.score`, makro i kolumny jak w [P0](ner-p0.md). PD to protected_direct, N z 4696. B to baza, K profil kalibracji. Dla v9 i v10 B = K, a C to dodatkowa kontrola z progiem v7, bez ponownego strojenia. U pokazuje sumę pokrycia B i drugiego przebiegu przy stratach. To pomiar zakresów, bez rozstrzygania konfliktów akcji. Sekundy obejmują proces i I/O bez scoringu, dla U sumę obu czasów. Równolegle trwały inne pomiary, różnice pojedynczych czasów są niemiarodajne.

|Model|Tryb|P|R|F1|F2|PD|N|FP|Strata B w bajtach|s|
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|upstream|B|.865576|.714351|.752870|.712550|.945190|4494|19440|0|17.88|
|upstream|K|.865242|.715109|.753064|.712969|.945329|4495|19494|6|17.84|
|upstream|U|.865242|.715109|.753064|.712969|.945329|4495|19500|0|35.71|
|v7|B|.849456|.712149|.727305|.695727|.932981|4437|19378|0|17.47|
|v7|K|.849680|.713078|.727974|.696592|.932981|4437|19451|2|22.56|
|v7|U|.849681|.713082|.727979|.696597|.932981|4437|19451|0|40.03|
|v9|B=K|.856441|.706187|.728618|.693212|.933630|4446|18210|0|22.25|
|v9|C|.856453|.706336|.728783|.693382|.933630|4446|18252|0|18.20|
|v10|B=K|.858027|.710898|.730626|.695808|.932344|4437|18023|0|19.62|
|v10|C|.857674|.711110|.730743|.696008|.932344|4437|18061|91|19.55|
|v10|U|.857686|.711110|.730745|.696009|.932344|4437|18061|0|39.18|

Upstream traci 6 bajtów poza adnotacjami, v7 traci 2 LOCATION, kontrola v10 traci 52 LOCATION i 39 ORGANIZATION. We wszystkich pozostałych klasach zero. Straty identyczne przed i po regexach. W 109 dokumentach bez adnotacji liczby dokumentów z maską i znaków FP wynoszą odpowiednio 42/951, 50/1321, 43/1075, 45/1310 dla każdego wariantu danego modelu. Brak adnotacji nie gwarantuje braku danych osobowych.

### Bez rechecku

Straty względem B z wyłączonym recheckiem wynoszą zero w każdej klasie i poza adnotacjami. Samo wyłączenie rechecku traci pokrycie względem standardowej bazy, patrz P0. Na negatywach zmienia się tylko upstream do 42/937 w obu próbach.

|Model|Tryb|P|R|F1|F2|PD|N|FP|s|
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
|upstream|B|.866447|.712692|.752125|.711445|.942432|4486|19115|21.56|
|upstream|K|.866145|.713570|.752366|.711960|.943101|4488|19181|22.17|
|v7|B|.849518|.711353|.726781|.694982|.931473|4430|19337|21.17|
|v7|K|.849745|.712342|.727488|.695904|.931639|4431|19407|21.99|
|v9|B=K|.856396|.705620|.728434|.693007|.932533|4442|18197|16.40|
|v9|C|.856407|.705770|.728598|.693178|.932533|4442|18239|16.42|
|v10|B=K|.858626|.709354|.730099|.695075|.930260|4430|17866|29.46|
|v10|C|.858307|.709618|.730274|.695335|.930260|4430|17918|30.72|

Próby 650 tokenów z recheckiem dla B, K i C nie zmieniły wyniku. John Smith 15/15, abc 0/15, ABC-12345678 0/15, Lipowa 12 tylko upstream 1/15 przy prefiksie 0, pozostałe 0/15. Pozycja 380 pozostaje nierozwiązana.

## Odtworzenie

Do odtworzenia historycznej bazy użyj standardowej kompilacji `063bf9e`. Nowsza wersja włącza [overlap i agregację ID](ner-overlap.md). Korpusy w `~/.cache/privaite-bench/corpora`, regexy w `../pii-ner/reports/v2/bench/regex_spans.jsonl`, konfiguracje `../pii-ner/camoai-*-ane.json`. Użyto pyarrow 27.0.0, tokenizers 0.23.3 i numpy 2.5.5.

```sh
cmake --build build --target camo_exact_spans -j8
export PYTHONPATH=../privaite-bench:scripts
py=../pii-ner/.venv/bin/python
"$py" tests/ner_p0_checks.py
"$py" scripts/ner_p0_grid.py
"$py" scripts/ner_p0_score.py privaite-ft '{"LOCATION":0.35,"RECORD_ID":0.25}'
for v in v7 v9 v10; do
  "$py" scripts/ner_p0_score.py "pii-minilm-$v" '{"LOCATION":0.45}'
done
```
