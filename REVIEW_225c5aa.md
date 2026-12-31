# CamoAI — przegląd 225c5aa

**High 3 · Medium 8 · Low 4**

Zakres `791b81e..225c5aa134efe8994b07e32cc7a5a1cfa42eadc9` obejmuje 23 commity, 56 plików po uwzględnieniu zmian nazw, 6650 dodanych i 474 usunięte linie. Numery linii odnoszą się do końcowego commitu. Zalecam wstrzymać wydanie do poprawienia priorytetu High.

## Konfiguracja, schemat i zapis ustawień

### High H1 — Równoczesne zapisy gubią potwierdzone zmiany

`src/app/config.cpp:702–735` · `save_settings_updates` · `src/http/handler.cpp:188`

Każdy wątek odczytuje całość, modyfikuje własną kopię i podmienia plik. Atomowy `rename` chroni tylko ostatnią operację. Na czterech workerach wysłałem jednocześnie dwa POST `/settings`, zmieniając `server.keep_alive_max_requests` na 8 i `server.upstream_max_attempts` na 2. Oba zwróciły `saved=true`. W pliku pozostała tylko pierwsza zmiana. Tak samo można stracić aktualizację reguł prywatności. Serializować cały cykl od odczytu do podmiany, a dla edytorów zewnętrznych sprawdzać wersję pliku. Dodać test dwóch równoległych zapisów rozłącznych kluczy.

### High H2 — Cofnięcie zmiany serwera może pozostawić starą politykę bez ostrzeżenia

`src/app/config.cpp:713–716,737–751` · `src/ops/dashboard/dashboard.js:1731–1735`

O wysłaniu SIGHUP decyduje różnica względem poprzedniego pliku, o komunikacie różnica względem procesu. Zapisałem razem `enforcement=shadow` i zmianę limitu keep-alive, następnie przywróciłem ustawienia serwera do stanu procesu. Drugi POST zwrócił `restart_required=[]`, licznik `reloads` pozostał równy 0, a `/inspect` nadal pokazywał `enforce`. W przeciwnym kierunku operator może sądzić, że przywrócił ochronę, gdy proces nadal działa w trybie shadow. Użyć jednego porównania z aktywnym stanem, uwzględniając `requested_port`. Potwierdzać przeładowanie dopiero po sukcesie i przetestować cofnięcie części zmian.

### Medium M1 — Plik tymczasowy dostaje właściwe prawa dopiero po zapisie

`src/app/config.cpp:717–735`

`ofstream` z `trunc` zapisuje pełny JSON przed `chmod`. Przy umask 022 i dostępnym katalogu nowy plik może mieć 0644 mimo 0600 oryginału. Przerwanie zapisu może zostawić taką kopię z literałami reguł lub wyjątkami. To ocena statyczna. Tworzyć plik wyłącznie jako nowy z prawami 0600, pisać przez uzyskany deskryptor, sprawdzić zamknięcie i sprzątać przy błędach. Przed podmianą zachować docelowe uprawnienia.

### Low L1 — Walidatory różnie traktują listy pól

`scripts/config_schema.py:219–229` · `src/masking/credentials.cpp:314–334` · `schema/config.schema.json:434–435`

Python sprawdza duplikaty łącznie, C++ osobno i potem scala zbiory. Proces wystartował z `fields=["password"]` i `additional_fields=["PASSWORD"]`, co Python zgłasza jako błąd. W drugą stronę C++ ogranicza połączony zbiór do 256 nazw, a schemat ogranicza każdą tablicę z osobna. Uzgodnić zasadę duplikatów i łączny limit z uwzględnieniem domyślnych nazw. Dodać wspólne przypadki do walidacji obu ścieżek.

## Maskowanie, detekcja i adaptery API

### High H3 — Ochrona pola pomija silniejszą regułę wartości

`src/api/native.cpp:116–123` · `src/api/mcp.hpp:69–76` · `src/masking/masking.cpp:381–411`

Po zmianie wartości przez `mask_credential` pętla wykonuje `continue`. Zwykła analiza wartości nie dostaje okazji zastosować `block` lub `redact`. W `/inspect` dla Responses z `function_call` i regułą blokującą literał `Project [A]+` pole `note` skutkowało `blocked=true`, a `password` dawało `blocked=false`. Przy `credentials.action=mask` także syntetyczny identyfikator AWS z testów trafił do odwracalnego tokenu, z `redacted=0`. Jest to sprzeczne z kolejnością działań z `docs/privacy.md:689–692`. Połączyć detekcje kontekstowe i treści przed utworzeniem tokenu, z pierwszeństwem blokady i nieodwracalnej redakcji. Sprawdzić również tablice i MCP. Odtworzenie dynamiczne dotyczy Responses.

## Serwer i transport HTTP

### Medium M2 — Ponowienia opóźniają zatrzymanie procesu

`src/http/transport.cpp:414–425` · `src/app/server.cpp:343–355`

`forward_impl` sprawdza anulowanie przed `sleep_for`, po czym przechodzi do następnej próby. Lokalny serwer zwracał 503 na `/v1/models`. Przy bazie 3000 ms, czterech próbach i domyślnej zerowej karencji wysłałem SIGTERM po 0,4 s. Proces zakończył się po kolejnych 20,63 s, a serwer obsłużył wszystkie cztery próby. Przy maksymalnej konfiguracji sam ostatni odstęp wynosi 640 s. Przekazywać sygnał końca karencji do wszystkich operacji, przerywać oczekiwanie i ponownie sprawdzać anulowanie przed transferem. Dodać test SIGTERM podczas oczekiwania na retry.

## Zarządzanie, ślady i diagnostyka

### Medium M3 — Wyłączenie liczników powoduje osiem błędów Doctor

`src/http/routes.cpp:432–448,483–489` · `handle_doctor`

W dwóch uruchomieniach z tą samą polityką zmieniłem wyłącznie `management.include_detection_counts`. Przy `true` wynik wynosił 8 pass, 0 fail, 1 skip. Przy `false` było 0 pass, 8 fail, 1 skip. `/inspect` nadal maskował e-mail, lecz raportował kategorię `custom`. Doctor wymaga nazw detektorów, których brak przy wyłączonej klasyfikacji. Zapewnić klasyfikację lokalnie dla prób diagnostycznych, niezależnie od ustawienia publikacji danych w historii. Dodać wariant do `tests/integration_management_endpoints.cpp:367`.

### Medium M4 — Ślad zachowuje liczniki mimo wyłączenia ich publikacji

`src/ops/management.cpp:323–335` · `Management::record` · `docs/operations.md:388`

Warunek `settings_.counts` obejmuje `actions` i `detections`. Te same wielkości są bezwarunkowo kopiowane do `restore`. Po inspekcji e-maila i hasła z wyłączonymi licznikami `/traces` zwrócił `restore.masked_tokens=1` oraz `restore.redacted_values=1`. Operator nie może wyłączyć zapisu dokładnej liczby operacji. Objąć pola liczbowe tym samym warunkiem i sprawdzić cały obiekt śladu w testach z `counts=false`.

### Medium M5 — Weryfikacja odtworzenia zależy od formatowania argumentów

`src/http/routes.cpp:140–149,268–274`

Dla Responses i `credentials.action=mask` argument `{"password":"abcdef"}` przeszedł weryfikację, a `{"password": "abcdef"}` zwrócił `restore_mismatch`. Adapter serializuje osadzony JSON bez spacji, a weryfikator porównuje ciągi znaków. W efekcie poprawnie odtworzony sekret powoduje alarm. Porównywać semantycznie pola rozpoznane przez adapter jako osadzony JSON, zachowując ścisłe porównanie zwykłego tekstu. Testować również różną kolejność kluczy.

### Medium M6 — Pierwsze wystąpienie końcówki zafałszowuje wynik redakcji

`src/http/routes.cpp:152–172,264–266` · `redaction_match`

Dla `alice@example.org password="abc xyz" xyz` inspekcja zwróciła jeden token, jedną redakcję i `restore_mismatch`. Po markerze algorytm szuka pierwszego ` xyz`, więc trafia wewnątrz hasła i odrzuca poprawną końcówkę. Oczekiwany powód to `irreversible_redactions`. Porównywać według faktycznych zakresów redakcji lub zakotwiczyć ostatni segment na końcu. Dodać przypadki powtarzanych fragmentów i wielu markerów.

## Dashboard

### Medium M7 — Formularz potwierdza wartość zmienioną podczas zapisu

`src/ops/dashboard/dashboard.js:1709–1729` · `saveFields`

Wyłączany jest tylko przycisk. Po `await` kod ustala stan zapisany według bieżącej zawartości kontrolek. W teście VM z opóźnioną odpowiedzią wysłałem `passthrough`, przed odpowiedzią wybrałem `enforce`. Formularz pokazywał `enforce`, ukrył ikonę zapisu i zgłosił przeładowanie. Dla JSON nowszy tekst jest wręcz nadpisywany. Zapamiętać przesłaną wersję każdego pola, aktualizować bazę według tej wersji i zachować późniejsze edycje jako niezapisane. Dodać próbę z opóźnionym POST do `tests/dashboard_tabs.mjs`.

### Medium M8 — Panel nie pozwala przywrócić domyślnej listy poświadczeń

`src/ops/dashboard/dashboard.js:1690–1697` · `src/app/config.cpp:538–539,638` · `src/masking/credentials.cpp:315–316`

Po zapisaniu własnego `credentials.fields` użytkownik widzi jako domyślny przykład `[]`. Serwer odrzuca pustą tablicę, a formularz odrzuca `null` i pusty tekst. Tylko usunięcie klucza przywraca wbudowany zestaw, więc zawężona ochrona pozostaje aktywna do ręcznej zmiany konfiguracji. Dodać jawne przywracanie domyślnej wartości wysyłające `null` i sprawdzić ponowną detekcję domyślnych pól.

### Low L2 — Opis śladu sugeruje wysyłkę danych z próby lokalnej

`src/ops/dashboard/dashboard.js:822–826,1068–1073`

Dla `inspect-12` z decyzją `masked` panel wyświetla równocześnie informację o braku ruchu i o maskowaniu przed przekazaniem żądania dostawcy. Taki rekord jest w `tests/dashboard_tabs.mjs:545–550`. Przekazać `dryRun` do `explainDecision` i sprawdzić brak twierdzeń o wysłaniu danych w obu typach prób.

## Rejestracja i uruchamianie testów

### Low L3 — Osiem nowych przypadków nie trafia do CTest

`CMakeLists.txt:1236–1240` · `tests/integration_proxy.cpp:350–523` · `tests/integration_management_endpoints.cpp:904`

Lista poleceń `ctest --show-only=json-v1` z filtrami Boost pomija cztery przypadki `shutdown_grace_*`, drugi sygnał, limit żądań keep-alive, Retry-After i `reject_invalid_server_network`. Uruchomione bezpośrednio przeszły 8/8. Dodać nazwy do odpowiednich grup i porównywać filtry z listą przypadków binarki, aby zwykłe CI wykrywało regresje.

### Low L4 — Opcjonalny test Chrome wymaga pustego magazynu po zapisaniu preferencji

`tests/dashboard_browser.mjs:47,69,87` · `src/ops/dashboard/dashboard.js:1824`

Test uruchamia proxy bez HOME i XDG_STATE_HOME. Lokalnie zakończył się błędem utworzenia katalogu klucza w `/var/lib/camoai`. Po wskazaniu zapisywalnego katalogu w kopii testu Chrome dotarł do asercji po wylogowaniu i zwrócił 1 zamiast 0. Kliknięcie Local console zapisuje `camoai_view`, co jest zgodne z testem preferencji. Ustawić prywatny katalog stanu fixture i sprawdzać brak klucza sesji oraz danych wejściowych, dopuszczając jawnie nieszkodliwe preferencje.

## Zakres weryfikacji i ograniczenia

- Przegląd skumulowanego diffu według modułów objął CMake, dokumentację, schemat i skrypty wraz z testami walidacji i ewaluacji, `app` i `core`, `api`, `detection` i `masking` z testami cache, core i prywatności, HTTP z testami proxy, TLS, transportu i obsługi procesu, `ops` z testami zarządzania oraz HTML, CSS i JS z migracją testów do ESM. Ocena dotyczy stanu końcowego. Nie budowałem pośrednich commitów.
- Gortex MCP wykazał 59 ścieżek, licząc osobno trzy pary zmienionych nazw. Analiza wpływu była częściowa, 53 z 56 plików kodu dopasowane, dwie wersje niepewne. Sprawdziłem diff Git między wskazanymi rewizjami. Gortex nie miał skonfigurowanych reguł guards i nie dopasował kontraktów sieciowych. Zachowanie HTTP sprawdziłem na loopback z syntetycznymi danymi.
- `ctest --test-dir cmake-build-debug -j4` zakończył się wynikiem 224/224 w 82,85 s. Użyłem istniejącego buildu debug, bez czystej kompilacji. Dodatkowe 8/8 przypadków uruchomiłem przez `camo_integration_tests`. Krótki `soak.mjs` przez 3 s przeszedł 19 wymian, z ostrzeżeniem `lsof` o niedostępnym woluminie. Nie jest to pomiar długotrwałego zużycia zasobów.
- W drzewie były lokalne zmiany `dashboard.css` i `dashboard.js`. Wyłączyłem je z oceny i niezależnie uruchomiłem `dashboard_tabs.mjs` i `dashboard_time.mjs` na archiwum `225c5aa`. Oba przeszły. Chrome używał zasobów z istniejącej binarki, której zgodności bajtowej z archiwum nie potwierdziłem. Wyniki Chrome opisuje L4. `git diff --check` zgłosił pusty wiersz na końcu `tests/ops.cpp:755`.
