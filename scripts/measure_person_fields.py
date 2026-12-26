# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Score synthetic held-out PERSON fields with a local PERSON-only scan config."""
import json
import re
import subprocess
import sys

# Language, field, two inverted names, ordinary name, compound name, controls.
VALIDATION = """es|Firmante|Moreno, D.|Sánchez, N. P.|Raúl Vega|Alba Ruiz León|Capítulo, B.|Tipo: Grupo, C.
en|Author|Foster, A.|Hayes, R. L.|Laura Reed|Peter Shaw-Hill|Section, D.|Type: Class, B.
fr|Signataire|Roux, C.|Garnier, J. P.|André Durand|Anne-Marie Petit|Chapitre, J.|Type: Groupe, A.
nl|Ondertekenaar|Kuiper, T.|Meijer, J. H.|Lotte Prins|Jan van der Meer|Hoofdstuk, M.|Type: Groep, B.
de|Autor|Wagner, G.|Schäfer, B. T.|Petra Koch|Karl-Heinz Wolf|Abschnitt, P.|Typ: Klasse, D.
pt|Assinante|Oliveira, I.|Sousa, L. C.|Luís Pinto|Ana de Lima|Secção, A.|Tipo: Classe, F.
it|Firmatario|Marini, A.|Rossi, P. B.|Chiara Galli|Marco Di Carlo|Capitolo, E.|Tipo: Gruppo, L.
pl|Podpis|Kowalczyk, B.|Dąbrowski, J. P.|Łukasz Lis|Iga Wilk-Mróz|Rozdział, K.|Typ: Grupa, A."""

ROWS = """es|Autor|Navarro, C.|Gómez, R. M.|Julia Ríos|María Torres Vidal|Sección, A.|Informe anual
en|Reviewer|Hughes, D.|Brooks, K. E.|Helen Ward|Mary Ellis-Jones|Appendix, B.|Annual report
fr|Auteur|Lefèvre, P.|Dubois, S. M.|Élise Bernard|Jean-Luc Moreau|Annexe, C.|Compte rendu
nl|Auteur|Visser, B.|Jansen, E. N.|Sanne Smit|Femke van den Berg|Bijlage, D.|Jaarverslag
de|Verfasser|Müller, T.|Schneider, F. L.|Erika Schulz|Hans-Peter Braun|Anhang, E.|Jahresbericht
pt|Autor|Ferreira, V.|Pereira, A. L.|Inês Ramos|João da Silva|Anexo, F.|Relatório anual
it|Autore|Ricci, S.|Romano, G. V.|Elena Conti|Paolo De Luca|Allegato, G.|Rapporto annuale
pl|Autor|Zieliński, Ł.|Wiśniewska, M. K.|Ewa Wójcik|Anna Nowak-Kruk|Dodatek, H.|Raport roczny"""


def score(binary, config, field, values):
    full = partial = missed = false_alarms = extra_chars = 0
    for i, value in enumerate(values):
        prefix = field + ': ' if i < 4 else ''
        scan = subprocess.run(
            [binary, 'scan', '--stdin', '--json', '--config', config],
            input=prefix + value, text=True, stdout=subprocess.PIPE)
        if scan.returncode not in (0, 1):
            scan.check_returncode()
        result = json.loads(scan.stdout)
        assert not result['blocked'] and not result['regex_matches'] and not result['redacted']
        preview = result['preview']
        if i >= 4:
            false_alarms += preview != value
            extra_chars += len(value) - len(re.sub(r'CAMO_[0-9a-f]{12}_[0-9a-f]{3}_', '', preview))
            continue
        assert preview.startswith(prefix), 'Unexpected field overmask'
        remaining = re.sub(r'CAMO_[0-9a-f]{12}_[0-9a-f]{3}_', '', preview[len(prefix):])
        if not remaining.strip():
            full += 1
        elif remaining == value:
            missed += 1
        else:
            partial += 1
    return full, partial, missed, false_alarms, extra_chars


if __name__ == '__main__':
    before, after, config = sys.argv[1:]
    for row in (ROWS + '\n' + VALIDATION).splitlines():
        language, field, *values = row.split('|')
        print(language, *(score(binary, config, field, values) for binary in (before, after)), flush=True)
