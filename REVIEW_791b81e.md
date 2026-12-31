# CamoAI — przegląd zmian od audytu 8bae235

Zakres `8bae235..791b81e` obejmuje 114 commitów i 195 plików (+11 437 / −4 616). Ocena dotyczy skumulowanego efektu zmian w wersji `791b81e`. Grupuję powiązane zmiany produkcyjne, testy i dokumentację. Liczę przyczyny, a nie liczbę dotkniętych formatów.

| High | Medium | Low |
|---:|---:|---:|
| 4 | 2 | 1 |

## Maskowanie i integracja z API

### H1 · High — wartości pól uwierzytelniających pozostają jawne

`src/api/mcp.hpp:20–24`, `src/masking/masking.cpp:272,448`, `tests/integration_privacy.cpp:57` (miejsca po usuniętych gałęziach i testach). Commit `dee74f0` celowo ograniczył katalog. Usunięcie obsługi `credential` zmienia jednak domyślne zachowanie także u użytkowników, którzy nie wpisali tej opcji do konfiguracji. MCP przestał przenosić informację o nazwie pola do maskowania wartości. Zniknęły też testy sprawdzające treść wysłaną do dostawcy.

W lokalnym `scan` tekst `{"password":"DemoPrivateValue42"}` wraca bez zmian, z zerem trafień. Tak samo dla `access_token`, `backup_api_key` i `presented_key`. Kontrola `password=DemoPrivateValue42` nadal podlega redakcji. Stara jawna konfiguracja `credentials` jest odrzucana, więc nie da się nią zachować poprzedniego zachowania.

Przywrócić domyślną redakcję wartości jednoznacznych pól w JSON i tekstowych argumentach narzędzi. Przywrócić testy treści żądania wychodzącego dla JSON, SSE i MCP z wartościami bez znanego prefiksu. Udokumentować migrację usuniętych opcji. Reprodukcja lokalna dotyczy skanera, wniosek o MCP wynika z diffu.

### H2 · High — końcowy myślnik wyłącza redakcję tokenu Docker

`src/masking/builtin_patterns.cpp:125`, `tests/core_credentials.cpp:56,77`. Klasa `[A-Za-z0-9_-]{27}` dopuszcza myślnik na końcu. Następujące `\b` wymaga wówczas znaku słowa po myślniku. Na końcu tekstu albo przed spacją granicy nie ma.

`scan` dla `dckr_pat_` + 26 liter `A` + `-` zwraca cały sekret. Zamiana ostatniego znaku na `A` daje `[REDACTED]`. Dopisanie `Z` po myślniku powoduje z kolei redakcję tylko prefiksu i pozostawia `Z`.

Sprawdzać granice względem alfabetu tokenu w walidatorze. Dodać przypadki z końcowym myślnikiem przed końcem tekstu, spacją, cudzysłowem i kolejnym znakiem tokenu.

### H3 · High — kropka kończąca zdanie odsłania sekret Azure

`src/masking/builtin_patterns.cpp:195`, `src/masking/validators_text.cpp:70–75`. Wzorzec dopuszcza maksymalnie 34 znaki po `Q~`. Dla maksymalnej długości kropka po wartości pozostaje poza dopasowaniem. Walidator uznaje ją za kontynuację tokenu i odrzuca całość.

`scan` dla `abc1Q~` + 34 litery `A` zwraca `[REDACTED]`. Po dopisaniu jednej kropki zwraca cały tekst bez trafień. To typowy przypadek wklejenia wartości do zdania.

Uwzględnić końcową interpunkcję przy sprawdzaniu prawej granicy. Przetestować kropkę przed końcem tekstu i odstępem oraz kropkę wewnątrz dłuższego identyfikatora.

### M1 · Medium — dwa numery telefonu rozdzielone spacją pozostają widoczne

`src/masking/builtin_patterns.cpp:176–177`, `src/masking/validators.cpp:697–706`. Zachłanna klasa cyfr i separatorów łączy dwa numery. Walidator odrzuca połączony ciąg przekraczający 15 cyfr, a skaner nie odzyskuje osobnych dopasowań.

`scan` maskuje oddzielnie `+14155552671` i `00442071234567`. Dla `+14155552671 00442071234567` podgląd zawiera oba numery w całości. Dwa trafienia `flag` nie zmieniają tekstu. Tak samo pierwszy numer pozostaje jawny przed kodem `90210`.

Po przekroczeniu limitu sprawdzać podział na granicach grup, w szczególności przed kolejnym prefiksem międzynarodowym. Dodać testy porównujące podgląd dla pary i obu pojedynczych wartości.

## Detekcja, koszt skanowania i współbieżność

### H4 · High — kwadratowy czas skanowania dat

`src/masking/scanners/date_of_birth.cpp:39–44,66,81–84`. `digits_run` czyta cały pozostały ciąg cyfr, choć `match_part` potrzebuje najwyżej dwóch cyfr i separatora. Pętla wywołuje `parse_date` przed sprawdzeniem lewej granicy, więc wielokrotnie przegląda te same sufiksy. Długi składnik liczbowy może zająć wątek obsługi na czas wielokrotnie dłuższy niż pozostałe detektory.

Lokalny pomiar pojedynczego procesu `scan` dla `1990-01-01 ` i powtórzeń cyfry `7` dał około 0,10 s dla 20 tys., 0,29 s dla 40 tys. i 1,09 s dla 80 tys. cyfr. Przy 50 tys. cyfr wynik spadł z 0,45 s do 0,022 s po ustawieniu `{"disabled":["date_of_birth"]}`. Problem wystąpił także dla `lpt` i `adaptive`.

Ograniczyć odczyt do szerokości składnika plus jeden znak kontrolny. Sprawdzać lewą granicę przed parsowaniem. Dodać test liniowego wzrostu liczby odczytanych znaków.

### L1 · Low — skaner maskuje początek dłuższego identyfikatora jako datę

`src/masking/scanners/date_of_birth.cpp:31–35,61,70`, `tests/core_masking.cpp:2172–2179`, `docs/prose-pii.md:19–22`. Dzień jest przycinany do dwóch cyfr, a `blocks_end` przepuszcza następną cyfrę. Dla `1990-01-019` wynik to placeholder i końcowe `9`. Dokumentacja deklaruje odrzucanie podobnych identyfikatorów. Testy obejmują dodatkową cyfrę z lewej i litery z prawej.

Odrzucać cyfrę bezpośrednio za datą w skanerze i walidatorze. Dodać testy obu kolejności daty, zachowując przypadek polskiego `r.`.

## Ewaluacja i testy jakości

### M2 · Medium — test jakości może zaliczyć jawny tekst jako chroniony

`scripts/independent_eval.py:190–211,222–225`, `tests/test_independent_eval.py:35–66`. Gdy odpowiedź zawiera `spans`, ewaluator wylicza pokrycie z deklarowanych przedziałów. Sprawdza liczbę operacji, ale pomija porównanie z `preview`. Regresja etapu zamiany tekstu może więc przejść kontrolę mimo poprawnego wykrycia i braku ochrony.

Potwierdzone z użyciem istniejącej atrapy CLI. Poniższy test zwrócił `coverage.recall = 1.0`, cztery chronione znaki i jedno trafienie klasy `person`, mimo że podgląd był identyczny z wejściem.

```python
from test_independent_eval import evaluate_case, response
r = evaluate_case(["en\t[person:Anna]\n"], {"Anna": response(
    "Anna", preview="Anna", masked=1,
    spans=[dict(start=0, end=4, label="person", action="mask")])})
print(r["coverage"], r["classes"])
```

Uruchomić z `PYTHONPATH=tests`. Zachować etykiety z `spans`, ale potwierdzić pokrycie w rzeczywistym podglądzie, uwzględniając scalone sąsiednie zastąpienia. W razie niespójności odrzucić wynik.

## Zakres weryfikacji

- Zmiany w 74 plikach `src`, 69 plikach testów, 19 skryptach i 33 pozostałych plikach objęto analizą różnic i kontrolami automatycznymi. Ręczna weryfikacja była selektywna. Analiza wpływu Gortex powiązała 183 ze 191 plików sklasyfikowanych jako kod. Sam poziom ryzyka w grafie nie wpływał na liczbę ustaleń.
- Dla pozostałych grup (transport i streaming, NER, konfiguracja i dashboard, budowanie, instalacja, CI, przykłady i dokumentacja) nie potwierdziłem dodatkowych niezależnych błędów. Nie uruchamiałem zdalnych workflow, pełnej macierzy platform, sanitizerów ani długotrwałego fuzzingu.
- Lokalny build `cmake --build build -j 6` i `ctest --test-dir build -j 4 --timeout 120` zakończyły się powodzeniem, 227/227. `python3 -m unittest discover -s tests -p 'test_*.py'` wykrył 43 testy, 42 przeszły, jeden pominięto.
- Próby `scan` wykorzystują dane syntetyczne podane bez końcowego znaku nowej linii przez `build/camoai scan --stdin --json`. Obserwacje dotyczą domyślnego profilu bez NER, o ile nie zaznaczono inaczej.
