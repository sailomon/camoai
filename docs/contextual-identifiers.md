# Contextual financial and government identifiers

The following built-ins mask the value after a same-line label. The label remains visible and the original value can be restored.

| Built-in | Example | Supported format |
| --- | --- | --- |
| `passport` | `Passport number: A12345678` | Nine digits, one uppercase letter and eight digits, or two uppercase letters and seven digits |
| `ein` | `EIN: 12-3456789` | US employer identification number with a hyphen |
| `tax_id` | `NIF 12345678Z` | Spanish personal NIF with eight digits and the [modulo 23 check letter](https://www.interior.gob.es/opencms/eu/servicios-al-ciudadano/tramites-y-gestiones/dni/calculo-del-digito-de-control-del-nif-nie/index.html) |
| `account_number` | `Bank account number is 23456789` | 8–17 consecutive digits after account number or account no |
| `customer_id` | `customer_id=CUS-123456` | 5–16 digits with optional uppercase prefix and optional hyphen. Spaced labels like `customer ID` use `record_id` |

Both tax rules also accept `tax ID` and `tax number`. Configure both rules when changing how generic tax labels are handled. These formats cover a subset of identifiers and do not verify issuance. Other detectors, including IBAN and Polish NIP validation, run independently.
