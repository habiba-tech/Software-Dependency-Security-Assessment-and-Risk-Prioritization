"""C9 stdlib-only CVSS severity parsing (S5.1).

Embedded CVSS v4.0 lookup and interpolation data derived from
FIRSTdotorg/cvss-v4-calculator commit
c5b0d409ae9f57c44264c6ce5f27d89298e1d32a.

Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""

from __future__ import annotations

import math
import re
from copy import deepcopy
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Iterable

from .finding_models import (
    SEVERITY_ENTRY_STATUSES,
    SeverityEntryParse,
    SeverityEntryStatus,
    SeverityParseDiagnostic,
    SeverityReason,
)

CVSS_V4_COMMIT_SHA = "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
CVSS_V4_SOURCE_URL = (
    "https://github.com/FIRSTdotorg/cvss-v4-calculator/tree/"
    + CVSS_V4_COMMIT_SHA
)
CVSS_V4_LICENSE = "BSD-2-Clause"
CVSS_V4_ATTRIBUTION = "Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors"
CVSS_V4_VERIFIED_FILE_HASHES: dict[str, str] = {
    "cvss_lookup.js": "d533fe625d95e15b7b488a4bf93dab5f7df16b7e38b0c8ee01281d7b31a8165e",
    "max_composed.js": "be707cc82c17993a04a84e47b1a8aaa1d0d212b56852254659ce77fd7d959f63",
    "max_severity.js": "f838ecb41bfd5114456e7fa7df8a8449ca2735c176867886fa34bd011dee0b24",
    "cvss_score.js": "453ce6767b5c3939b51d1f21315f2649e47b5abeca674be287e94b524472a1bc",
}
CVSS_V3_REFERENCE_HASHES: dict[str, str] = {
    "cvsscalc30.js": "382adaab554ceba55251eaa2550108bc81eea951427ad7cbdb961b8b67508c69",
    "cvsscalc31.js": "0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb",
}

ALLOWED_NUMERIC_KEYS: tuple[str, ...] = (
    "base_score",
    "baseScore",
    "cvss_score",
    "cvssScore",
    "score",
)
_NUMERIC_KEY_ORDER: tuple[str, ...] = tuple(sorted(ALLOWED_NUMERIC_KEYS))
_NUMERIC_STRING_RE = re.compile(r"^(?:0|[1-9]\d*)(?:\.\d+)?$")
_VECTOR_VERSION_RE = re.compile(r"^CVSS:(\d+\.\d+)(?:/|$)")
_SUPPORTED_TYPES: dict[str, tuple[str, ...]] = {
    "CVSS_V3": ("3.0", "3.1"),
    "CVSS_V4": ("4.0",),
}

_V3_BASE_KEYS: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_TEMPORAL_KEYS: tuple[str, ...] = ("E", "RL", "RC")
_V3_ENVIRONMENTAL_KEYS: tuple[str, ...] = (
    "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"
)
_V3_METRIC_VALUES: dict[str, str] = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "NLH",
    "I": "NLH",
    "A": "NLH",
    "E": "XUPFH",
    "RL": "XOTWU",
    "RC": "XURC",
    "CR": "XLMH",
    "IR": "XLMH",
    "AR": "XLMH",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MPR": "XNLH",
    "MUI": "XNR",
    "MS": "XUC",
    "MC": "XNLH",
    "MI": "XNLH",
    "MA": "XNLH",
}
_V3_WEIGHT: dict[str, Any] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"H": 0.44, "L": 0.77},
    "PR": {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.5},
    },
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 6.42, "C": 7.52},
    "CIA": {"N": 0, "L": 0.22, "H": 0.56},
    "E": {"X": 1, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1},
    "RL": {"X": 1, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1},
    "RC": {"X": 1, "U": 0.92, "R": 0.96, "C": 1},
    "CIAR": {"X": 1, "L": 0.5, "M": 1, "H": 1.5},
}
_V3_EXPLOITABILITY_COEFFICIENT = 8.22
_V3_SCOPE_COEFFICIENT = 1.08

CVSS_V4_LOOKUP = {'000000': 10,
 '000001': 9.9,
 '000010': 9.8,
 '000011': 9.5,
 '000020': 9.5,
 '000021': 9.2,
 '000100': 10,
 '000101': 9.6,
 '000110': 9.3,
 '000111': 8.7,
 '000120': 9.1,
 '000121': 8.1,
 '000200': 9.3,
 '000201': 9,
 '000210': 8.9,
 '000211': 8,
 '000220': 8.1,
 '000221': 6.8,
 '001000': 9.8,
 '001001': 9.5,
 '001010': 9.5,
 '001011': 9.2,
 '001020': 9,
 '001021': 8.4,
 '001100': 9.3,
 '001101': 9.2,
 '001110': 8.9,
 '001111': 8.1,
 '001120': 8.1,
 '001121': 6.5,
 '001200': 8.8,
 '001201': 8,
 '001210': 7.8,
 '001211': 7,
 '001220': 6.9,
 '001221': 4.8,
 '002001': 9.2,
 '002011': 8.2,
 '002021': 7.2,
 '002101': 7.9,
 '002111': 6.9,
 '002121': 5,
 '002201': 6.9,
 '002211': 5.5,
 '002221': 2.7,
 '010000': 9.9,
 '010001': 9.7,
 '010010': 9.5,
 '010011': 9.2,
 '010020': 9.2,
 '010021': 8.5,
 '010100': 9.5,
 '010101': 9.1,
 '010110': 9,
 '010111': 8.3,
 '010120': 8.4,
 '010121': 7.1,
 '010200': 9.2,
 '010201': 8.1,
 '010210': 8.2,
 '010211': 7.1,
 '010220': 7.2,
 '010221': 5.3,
 '011000': 9.5,
 '011001': 9.3,
 '011010': 9.2,
 '011011': 8.5,
 '011020': 8.5,
 '011021': 7.3,
 '011100': 9.2,
 '011101': 8.2,
 '011110': 8,
 '011111': 7.2,
 '011120': 7,
 '011121': 5.9,
 '011200': 8.4,
 '011201': 7,
 '011210': 7.1,
 '011211': 5.2,
 '011220': 5,
 '011221': 3,
 '012001': 8.6,
 '012011': 7.5,
 '012021': 5.2,
 '012101': 7.1,
 '012111': 5.2,
 '012121': 2.9,
 '012201': 6.3,
 '012211': 2.9,
 '012221': 1.7,
 '100000': 9.8,
 '100001': 9.5,
 '100010': 9.4,
 '100011': 8.7,
 '100020': 9.1,
 '100021': 8.1,
 '100100': 9.4,
 '100101': 8.9,
 '100110': 8.6,
 '100111': 7.4,
 '100120': 7.7,
 '100121': 6.4,
 '100200': 8.7,
 '100201': 7.5,
 '100210': 7.4,
 '100211': 6.3,
 '100220': 6.3,
 '100221': 4.9,
 '101000': 9.4,
 '101001': 8.9,
 '101010': 8.8,
 '101011': 7.7,
 '101020': 7.6,
 '101021': 6.7,
 '101100': 8.6,
 '101101': 7.6,
 '101110': 7.4,
 '101111': 5.8,
 '101120': 5.9,
 '101121': 5,
 '101200': 7.2,
 '101201': 5.7,
 '101210': 5.7,
 '101211': 5.2,
 '101220': 5.2,
 '101221': 2.5,
 '102001': 8.3,
 '102011': 7,
 '102021': 5.4,
 '102101': 6.5,
 '102111': 5.8,
 '102121': 2.6,
 '102201': 5.3,
 '102211': 2.1,
 '102221': 1.3,
 '110000': 9.5,
 '110001': 9,
 '110010': 8.8,
 '110011': 7.6,
 '110020': 7.6,
 '110021': 7,
 '110100': 9,
 '110101': 7.7,
 '110110': 7.5,
 '110111': 6.2,
 '110120': 6.1,
 '110121': 5.3,
 '110200': 7.7,
 '110201': 6.6,
 '110210': 6.8,
 '110211': 5.9,
 '110220': 5.2,
 '110221': 3,
 '111000': 8.9,
 '111001': 7.8,
 '111010': 7.6,
 '111011': 6.7,
 '111020': 6.2,
 '111021': 5.8,
 '111100': 7.4,
 '111101': 5.9,
 '111110': 5.7,
 '111111': 5.7,
 '111120': 4.7,
 '111121': 2.3,
 '111200': 6.1,
 '111201': 5.2,
 '111210': 5.7,
 '111211': 2.9,
 '111220': 2.4,
 '111221': 1.6,
 '112001': 7.1,
 '112011': 5.9,
 '112021': 3,
 '112101': 5.8,
 '112111': 2.6,
 '112121': 1.5,
 '112201': 2.3,
 '112211': 1.3,
 '112221': 0.6,
 '200000': 9.3,
 '200001': 8.7,
 '200010': 8.6,
 '200011': 7.2,
 '200020': 7.5,
 '200021': 5.8,
 '200100': 8.6,
 '200101': 7.4,
 '200110': 7.4,
 '200111': 6.1,
 '200120': 5.6,
 '200121': 3.4,
 '200200': 7,
 '200201': 5.4,
 '200210': 5.2,
 '200211': 4,
 '200220': 4,
 '200221': 2.2,
 '201000': 8.5,
 '201001': 7.5,
 '201010': 7.4,
 '201011': 5.5,
 '201020': 6.2,
 '201021': 5.1,
 '201100': 7.2,
 '201101': 5.7,
 '201110': 5.5,
 '201111': 4.1,
 '201120': 4.6,
 '201121': 1.9,
 '201200': 5.3,
 '201201': 3.6,
 '201210': 3.4,
 '201211': 1.9,
 '201220': 1.9,
 '201221': 0.8,
 '202001': 6.4,
 '202011': 5.1,
 '202021': 2,
 '202101': 4.7,
 '202111': 2.1,
 '202121': 1.1,
 '202201': 2.4,
 '202211': 0.9,
 '202221': 0.4,
 '210000': 8.8,
 '210001': 7.5,
 '210010': 7.3,
 '210011': 5.3,
 '210020': 6,
 '210021': 5,
 '210100': 7.3,
 '210101': 5.5,
 '210110': 5.9,
 '210111': 4,
 '210120': 4.1,
 '210121': 2,
 '210200': 5.4,
 '210201': 4.3,
 '210210': 4.5,
 '210211': 2.2,
 '210220': 2,
 '210221': 1.1,
 '211000': 7.5,
 '211001': 5.5,
 '211010': 5.8,
 '211011': 4.5,
 '211020': 4,
 '211021': 2.1,
 '211100': 6.1,
 '211101': 5.1,
 '211110': 4.8,
 '211111': 1.8,
 '211120': 2,
 '211121': 0.9,
 '211200': 4.6,
 '211201': 1.8,
 '211210': 1.7,
 '211211': 0.7,
 '211220': 0.8,
 '211221': 0.2,
 '212001': 5.3,
 '212011': 2.4,
 '212021': 1.4,
 '212101': 2.4,
 '212111': 1.2,
 '212121': 0.5,
 '212201': 1,
 '212211': 0.3,
 '212221': 0.1}

CVSS_V4_MAX_COMPOSED = {'eq1': {0: ['AV:N/PR:N/UI:N/'],
         1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'],
         2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/']},
 'eq2': {0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/']},
 'eq3': {0: {'0': ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'],
             '1': ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/']},
         1: {'0': ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'],
             '1': ['VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/',
                   'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/',
                   'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/',
                   'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/',
                   'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/']},
         2: {'1': ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/']}},
 'eq4': {0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/']},
 'eq5': {0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/']}}

CVSS_V4_MAX_SEVERITY = {'eq1': {0: 1, 1: 4, 2: 5},
 'eq2': {0: 1, 1: 2},
 'eq3eq6': {0: {'0': 7, '1': 6}, 1: {'0': 8, '1': 8}, 2: {'1': 10}},
 'eq4': {0: 6, 1: 5, 2: 4},
 'eq5': {0: 1, 1: 1, 2: 1}}

CVSS_V4_METRIC_VALUES = {'AV': ['N', 'A', 'L', 'P'],
 'AC': ['L', 'H'],
 'AT': ['N', 'P'],
 'PR': ['N', 'L', 'H'],
 'UI': ['N', 'P', 'A'],
 'VC': ['H', 'L', 'N'],
 'VI': ['H', 'L', 'N'],
 'VA': ['H', 'L', 'N'],
 'SC': ['H', 'L', 'N'],
 'SI': ['H', 'L', 'N'],
 'SA': ['H', 'L', 'N'],
 'E': ['X', 'A', 'P', 'U'],
 'CR': ['X', 'H', 'M', 'L'],
 'IR': ['X', 'H', 'M', 'L'],
 'AR': ['X', 'H', 'M', 'L'],
 'MAV': ['X', 'N', 'A', 'L', 'P'],
 'MAC': ['X', 'L', 'H'],
 'MAT': ['X', 'N', 'P'],
 'MPR': ['X', 'N', 'L', 'H'],
 'MUI': ['X', 'N', 'P', 'A'],
 'MVC': ['X', 'H', 'L', 'N'],
 'MVI': ['X', 'H', 'L', 'N'],
 'MVA': ['X', 'H', 'L', 'N'],
 'MSC': ['X', 'H', 'L', 'N'],
 'MSI': ['X', 'S', 'H', 'L', 'N'],
 'MSA': ['X', 'S', 'H', 'L', 'N'],
 'S': ['X', 'N', 'P'],
 'AU': ['X', 'N', 'Y'],
 'R': ['X', 'A', 'U', 'I'],
 'V': ['X', 'D', 'C'],
 'RE': ['X', 'L', 'M', 'H'],
 'U': ['X', 'Clear', 'Green', 'Amber', 'Red']}

CVSS_V4_METRIC_ORDER: tuple[str, ...] = tuple(CVSS_V4_METRIC_VALUES.keys())
CVSS_V4_BASE_KEYS: tuple[str, ...] = CVSS_V4_METRIC_ORDER[:11]
CVSS_V4_THREAT_KEYS: tuple[str, ...] = ("E",)
CVSS_V4_ENVIRONMENTAL_KEYS: tuple[str, ...] = CVSS_V4_METRIC_ORDER[12:26]
CVSS_V4_SUPPLEMENTAL_KEYS: tuple[str, ...] = CVSS_V4_METRIC_ORDER[26:]

_ZERO = Decimal("0")
_ONE_DECIMAL = Decimal("0.1")
_TEN = Decimal("10")

_V4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}


def _round_up_v30(value: float) -> float:
    return math.ceil(value * 10) / 10


def _round_up_v31(value: float) -> float:
    int_input = math.floor(value * 100000 + 0.5)
    if int_input % 10000 == 0:
        return int_input / 100000
    return (int_input // 10000 + 1) / 10


def _parse_numeric_value(value: Any) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        parsed = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            return None
        parsed = Decimal(str(value))
    elif isinstance(value, str):
        if not _NUMERIC_STRING_RE.fullmatch(value):
            return None
        parsed = Decimal(value)
    else:
        return None
    if parsed < _ZERO or parsed > _TEN:
        return None
    return parsed


def _one_decimal(value: Decimal) -> Decimal:
    return value.quantize(_ONE_DECIMAL, rounding=ROUND_HALF_UP)


def _collect_numeric_fields(
    entry: dict[str, Any],
) -> tuple[dict[str, Decimal], list[str], dict[str, Any]]:
    valid: dict[str, Decimal] = {}
    malformed: list[str] = []
    shown: dict[str, Any] = {}
    for key in _NUMERIC_KEY_ORDER:
        if key not in entry:
            continue
        raw = entry[key]
        if key == "score" and isinstance(raw, str) and raw.startswith("CVSS:"):
            continue
        shown[key] = deepcopy(raw)
        parsed = _parse_numeric_value(raw)
        if parsed is None:
            malformed.append(key)
        else:
            valid[key] = parsed
    return valid, malformed, shown


def _fail(
    entry_parse: SeverityEntryParse,
    status: SeverityEntryStatus,
    reason: SeverityReason,
    components: dict[str, Any] | None = None,
) -> SeverityEntryParse:
    entry_parse.status = status
    entry_parse.reason = reason
    if components is not None:
        entry_parse.score_components = components
    return entry_parse


def _accept(
    entry_parse: SeverityEntryParse,
    score: float,
    components: dict[str, Any],
    metric_version: str | None = None,
    label: str | None = None,
    has_supplemental: bool = False,
) -> SeverityEntryParse:
    entry_parse.status = "accepted"
    entry_parse.reason = "none"
    entry_parse.score = score
    entry_parse.metric_version = metric_version
    entry_parse.label = label
    entry_parse.has_supplemental = has_supplemental
    entry_parse.score_components = components
    return entry_parse


def _score_v3_vector(
    vector: str, version: str
) -> tuple[float, dict[str, Any]] | None:
    prefix = f"CVSS:{version}"
    parts = vector.split("/")
    if parts[0] != prefix or len(parts) < 2:
        return None
    metrics: dict[str, str] = {}
    for token in parts[1:]:
        if token.count(":") != 1:
            return None
        key, value = token.split(":")
        if key in metrics or key not in _V3_METRIC_VALUES:
            return None
        if value not in _V3_METRIC_VALUES[key]:
            return None
        metrics[key] = value
    if not all(key in metrics for key in _V3_BASE_KEYS):
        return None

    round_up = _round_up_v30 if version == "3.0" else _round_up_v31
    weight = _V3_WEIGHT
    get = lambda key, default="X": metrics.get(key, default)

    av = weight["AV"][metrics["AV"]]
    ac = weight["AC"][metrics["AC"]]
    pr = weight["PR"][metrics["S"]][metrics["PR"]]
    ui = weight["UI"][metrics["UI"]]
    scope_weight = weight["S"][metrics["S"]]
    c = weight["CIA"][metrics["C"]]
    i = weight["CIA"][metrics["I"]]
    a = weight["CIA"][metrics["A"]]
    e = weight["E"][get("E")]
    rl = weight["RL"][get("RL")]
    rc = weight["RC"][get("RC")]

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if metrics["S"] == "U":
        impact = scope_weight * iss
    else:
        impact = scope_weight * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    exploitability = (
        _V3_EXPLOITABILITY_COEFFICIENT * av * ac * pr * ui
    )
    if impact <= 0:
        base_score = 0.0
    elif metrics["S"] == "U":
        base_score = round_up(min(exploitability + impact, 10))
    else:
        base_score = round_up(min((exploitability + impact) * _V3_SCOPE_COEFFICIENT, 10))
    temporal_score = round_up(base_score * e * rl * rc)

    cr = weight["CIAR"][get("CR")]
    ir = weight["CIAR"][get("IR")]
    ar = weight["CIAR"][get("AR")]
    effective_scope = get("MS")
    if effective_scope == "X":
        effective_scope = metrics["S"]
    mav = weight["AV"][get("MAV") if get("MAV") != "X" else metrics["AV"]]
    mac = weight["AC"][get("MAC") if get("MAC") != "X" else metrics["AC"]]
    mpr = weight["PR"][effective_scope][
        get("MPR") if get("MPR") != "X" else metrics["PR"]
    ]
    mui = weight["UI"][get("MUI") if get("MUI") != "X" else metrics["UI"]]
    ms = weight["S"][effective_scope]
    mc = weight["CIA"][get("MC") if get("MC") != "X" else metrics["C"]]
    mi = weight["CIA"][get("MI") if get("MI") != "X" else metrics["I"]]
    ma = weight["CIA"][get("MA") if get("MA") != "X" else metrics["A"]]

    miss = min(
        1 - ((1 - mc * cr) * (1 - mi * ir) * (1 - ma * ar)), 0.915
    )
    if effective_scope == "U":
        modified_impact = ms * miss
    elif version == "3.0":
        modified_impact = ms * (miss - 0.029) - 3.25 * math.pow(miss - 0.02, 15)
    else:
        modified_impact = ms * (miss - 0.029) - 3.25 * math.pow(
            miss * 0.9731 - 0.02, 13
        )
    modified_exploitability = (
        _V3_EXPLOITABILITY_COEFFICIENT * mav * mac * mpr * mui
    )
    if modified_impact <= 0:
        environmental_score = 0.0
    elif effective_scope == "U":
        environmental_score = round_up(
            round_up(min(modified_impact + modified_exploitability, 10)) * e * rl * rc
        )
    else:
        environmental_score = round_up(
            round_up(
                min(_V3_SCOPE_COEFFICIENT * (modified_impact + modified_exploitability), 10)
            )
            * e
            * rl
            * rc
        )

    if any(key in metrics for key in _V3_ENVIRONMENTAL_KEYS):
        selected_component = "environmental_score"
        score = environmental_score
    elif any(key in metrics for key in _V3_TEMPORAL_KEYS):
        selected_component = "temporal_score"
        score = temporal_score
    else:
        selected_component = "base_score"
        score = base_score
    return score, {
        "base_score": base_score,
        "temporal_score": temporal_score,
        "environmental_score": environmental_score,
        "selected_component": selected_component,
    }


def _v4_effective(selected: dict[str, str], metric: str) -> str:
    value = selected[metric]
    if metric == "E" and value == "X":
        return "A"
    if metric in ("CR", "IR", "AR") and value == "X":
        return "H"
    modified_key = "M" + metric
    if modified_key in selected and selected[modified_key] != "X":
        return selected[modified_key]
    return value


def _v4_macro_vector(selected: dict[str, str]) -> str:
    eff = lambda metric: _v4_effective(selected, metric)
    av, ac, at, pr, ui = eff("AV"), eff("AC"), eff("AT"), eff("PR"), eff("UI")
    vc, vi, va = eff("VC"), eff("VI"), eff("VA")
    sc, si, sa = eff("SC"), eff("SI"), eff("SA")
    cr, ir, ar = eff("CR"), eff("IR"), eff("AR")
    msi, msa = eff("MSI"), eff("MSA")
    e = eff("E")

    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    eq2 = 0 if ac == "L" and at == "N" else 1

    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2

    if msi == "S" or msa == "S":
        eq4 = 0
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = 1
    else:
        eq4 = 2

    eq5 = 0 if e == "A" else 1 if e == "P" else 2

    eq6 = 0 if (
        (cr == "H" and vc == "H")
        or (ir == "H" and vi == "H")
        or (ar == "H" and va == "H")
    ) else 1

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _v4_lookup(macro: str) -> float | None:
    if macro not in CVSS_V4_LOOKUP:
        return None
    return float(CVSS_V4_LOOKUP[macro])


def _score_v4(selected: dict[str, str]) -> tuple[float, dict[str, Any]] | None:
    eff = lambda metric: _v4_effective(selected, metric)
    macro = _v4_macro_vector(selected)
    if all(
        eff(metric) == "N"
        for metric in ("VC", "VI", "VA", "SC", "SI", "SA")
    ):
        return 0.0, {
            "macro_vector": macro,
            "lookup_score": 0.0,
            "shortcut": "no_impact",
        }

    value = _v4_lookup(macro)
    if value is None:
        return None
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(char) for char in macro)
    eq6_str = str(eq6)

    score_eq1_next = _v4_lookup(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    score_eq2_next = _v4_lookup(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    if (eq3, eq6) == (0, 0):
        left = _v4_lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = _v4_lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if left is not None and right is not None and left > right:
            score_eq3eq6_next = left
        else:
            score_eq3eq6_next = right
    elif (eq3, eq6) == (1, 1) or (eq3, eq6) == (0, 1):
        score_eq3eq6_next = _v4_lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif (eq3, eq6) == (1, 0):
        score_eq3eq6_next = _v4_lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    else:
        score_eq3eq6_next = _v4_lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")
    score_eq4_next = _v4_lookup(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    score_eq5_next = _v4_lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    max_vectors = []
    for eq1_max in CVSS_V4_MAX_COMPOSED["eq1"][eq1]:
        for eq2_max in CVSS_V4_MAX_COMPOSED["eq2"][eq2]:
            for eq3eq6_max in CVSS_V4_MAX_COMPOSED["eq3"][eq3][eq6_str]:
                for eq4_max in CVSS_V4_MAX_COMPOSED["eq4"][eq4]:
                    for eq5_max in CVSS_V4_MAX_COMPOSED["eq5"][eq5]:
                        max_vectors.append(
                            eq1_max + eq2_max + eq3eq6_max + eq4_max + eq5_max
                        )

    chosen_max = None
    distances: dict[str, float] = {}
    for candidate in max_vectors:
        candidate_values = {
            key: value
            for key, value in (
                part.split(":") for part in candidate.split("/") if part
            )
        }
        current_distances = {
            metric: _V4_LEVELS[metric][eff(metric)]
            - _V4_LEVELS[metric][candidate_values[metric]]
            for metric in _V4_LEVELS
        }
        if any(delta < 0 for delta in current_distances.values()):
            continue
        chosen_max = candidate
        distances = current_distances
        break
    if chosen_max is None:
        return None

    current_eq1 = distances["AV"] + distances["PR"] + distances["UI"]
    current_eq2 = distances["AC"] + distances["AT"]
    current_eq3eq6 = (
        distances["VC"]
        + distances["VI"]
        + distances["VA"]
        + distances["CR"]
        + distances["IR"]
        + distances["AR"]
    )
    current_eq4 = distances["SC"] + distances["SI"] + distances["SA"]
    current_eq5 = 0.0

    normalized = 0.0
    n_existing_lower = 0
    lower_scores = (
        ("eq1", current_eq1, score_eq1_next, CVSS_V4_MAX_SEVERITY["eq1"][eq1]),
        ("eq2", current_eq2, score_eq2_next, CVSS_V4_MAX_SEVERITY["eq2"][eq2]),
        (
            "eq3eq6",
            current_eq3eq6,
            score_eq3eq6_next,
            CVSS_V4_MAX_SEVERITY["eq3eq6"][eq3][eq6_str],
        ),
        ("eq4", current_eq4, score_eq4_next, CVSS_V4_MAX_SEVERITY["eq4"][eq4]),
        ("eq5", current_eq5, score_eq5_next, CVSS_V4_MAX_SEVERITY["eq5"][eq5]),
    )
    for _, distance, lower_score, max_severity in lower_scores:
        if lower_score is None:
            continue
        n_existing_lower += 1
        percent = distance / (0.1 * max_severity)
        normalized += (value - lower_score) * percent
    mean_distance = normalized / n_existing_lower if n_existing_lower else 0.0
    result = max(0.0, min(10.0, value - mean_distance))
    rounded = math.floor(result * 10 + 0.5) / 10
    return rounded, {
        "macro_vector": macro,
        "lookup_score": value,
        "max_vector": chosen_max,
        "mean_distance": mean_distance,
        "severity_distances": dict(sorted(distances.items())),
    }


def _parse_v4_vector(
    vector: str,
) -> tuple[float, str, bool, dict[str, Any]] | None:
    parts = vector.split("/")
    if parts[0] != "CVSS:4.0" or len(parts) < 12:
        return None
    token_parts = parts[1:]
    base_tokens = token_parts[:11]
    if [token.split(":")[0] for token in base_tokens] != list(CVSS_V4_BASE_KEYS):
        return None
    selected = {metric: "X" for metric in CVSS_V4_METRIC_ORDER}
    metric_positions = {metric: pos for pos, metric in enumerate(CVSS_V4_METRIC_ORDER)}
    last_pos = -1
    for token in token_parts:
        if token.count(":") != 1:
            return None
        key, value = token.split(":")
        if key not in metric_positions:
            return None
        pos = metric_positions[key]
        if pos <= last_pos:
            return None
        if value not in CVSS_V4_METRIC_VALUES[key]:
            return None
        selected[key] = value
        last_pos = pos
    if any(selected[metric] == "X" for metric in CVSS_V4_BASE_KEYS):
        return None

    threat_present = selected["E"] != "X"
    environmental_present = any(
        selected[metric] != "X" for metric in CVSS_V4_ENVIRONMENTAL_KEYS
    )
    supplemental_present = any(
        selected[metric] != "X" for metric in CVSS_V4_SUPPLEMENTAL_KEYS
    )
    label = "CVSS-B"
    if threat_present:
        label += "T"
    if environmental_present:
        label += "E"
    scored = _score_v4(selected)
    if scored is None:
        return None
    score, components = scored
    components["label"] = label
    components["has_supplemental"] = supplemental_present
    components["supplemental_metrics"] = {
        metric: selected[metric]
        for metric in CVSS_V4_SUPPLEMENTAL_KEYS
        if selected[metric] != "X"
    }
    return score, label, supplemental_present, components


def _vector_version(vector: str) -> str | None:
    match = _VECTOR_VERSION_RE.match(vector)
    return match.group(1) if match else None


def _original_source(entry: Any) -> Any:
    if not isinstance(entry, dict) or "source" not in entry:
        return None
    return deepcopy(entry["source"])


def parse_severity_entry(entry: Any, index: int) -> SeverityEntryParse:
    raw = deepcopy(entry)
    shown_numeric = _collect_numeric_fields(entry)[2] if isinstance(entry, dict) else {}
    parsed = SeverityEntryParse(
        index=index,
        status="rejected_invalid",
        reason="missing_or_non_dict_entry",
        source=_original_source(entry),
        numeric_fields=shown_numeric,
        raw=raw,
    )
    if not isinstance(entry, dict):
        return parsed

    declared = entry.get("type")
    if isinstance(declared, str) and declared:
        parsed.declared_type = declared
    if not isinstance(declared, str) or not declared:
        return _fail(parsed, "rejected_invalid", "missing_type")
    if declared not in _SUPPORTED_TYPES:
        return _fail(parsed, "excluded_unsupported_type", "unsupported_type")

    valid_numeric, malformed_numeric, shown_numeric = _collect_numeric_fields(entry)
    parsed.numeric_fields = shown_numeric
    score_raw = entry.get("score")
    vector_raw = (
        score_raw
        if isinstance(score_raw, str) and score_raw.startswith("CVSS:")
        else None
    )

    if vector_raw is not None:
        parsed.vector = vector_raw
        version = _vector_version(vector_raw)
        if version is None:
            return _fail(parsed, "rejected_invalid", "invalid_vector")
        parsed.metric_version = version
        if version not in ("3.0", "3.1", "4.0"):
            return _fail(parsed, "rejected_invalid", "unsupported_cvss_version")
        if version not in _SUPPORTED_TYPES[declared]:
            return _fail(parsed, "rejected_invalid", "type_version_mismatch")
        if malformed_numeric:
            return _fail(parsed, "rejected_invalid", "malformed_numeric_field")
        if len(set(valid_numeric.values())) > 1:
            return _fail(parsed, "rejected_conflict", "conflicting_numeric_fields")

        if version in ("3.0", "3.1"):
            scored_v3 = _score_v3_vector(vector_raw, version)
            if scored_v3 is None:
                return _fail(parsed, "rejected_invalid", "invalid_vector")
            score, components = scored_v3
            label = None
            has_supplemental = False
        else:
            scored_v4 = _parse_v4_vector(vector_raw)
            if scored_v4 is None:
                return _fail(parsed, "rejected_invalid", "invalid_vector")
            score, label, has_supplemental, components = scored_v4

        parsed.has_supplemental = has_supplemental
        vector_decimal = Decimal(f"{score:.1f}")
        if valid_numeric:
            numeric_value = next(iter(valid_numeric.values()))
            normalized_numeric = _one_decimal(numeric_value)
            if normalized_numeric != vector_decimal:
                components = {
                    **components,
                    "numeric_vector_conflict": {
                        "declared_numeric": str(numeric_value),
                        "normalized_numeric": str(normalized_numeric),
                        "vector_score": str(vector_decimal),
                    },
                }
                return _fail(
                    parsed,
                    "rejected_conflict",
                    "numeric_vector_conflict",
                    components,
                )
        return _accept(
            parsed,
            score,
            components,
            metric_version=version,
            label=label,
            has_supplemental=has_supplemental,
        )

    if not valid_numeric and not malformed_numeric:
        return _fail(parsed, "rejected_invalid", "missing_score")
    if malformed_numeric:
        return _fail(parsed, "rejected_invalid", "malformed_numeric_field")
    if len(set(valid_numeric.values())) > 1:
        return _fail(parsed, "rejected_conflict", "conflicting_numeric_fields")
    numeric_value = next(iter(valid_numeric.values()))
    normalized = _one_decimal(numeric_value)
    return _accept(
        parsed,
        float(normalized),
        {
            "declared_numeric": str(numeric_value),
            "normalized_score": f"{float(normalized):.1f}",
        },
    )


def parse_vulnerability_severity(
    entries: Iterable[Any] | None,
) -> SeverityParseDiagnostic:
    counts: dict[str, int] = {status: 0 for status in SEVERITY_ENTRY_STATUSES}
    reason_counts: dict[str, int] = {}
    parsed_entries: list[SeverityEntryParse] = []
    selected_index: int | None = None
    selected_score: float | None = None
    selected_method: str | None = None

    for index, entry in enumerate(entries or ()):
        parsed = parse_severity_entry(entry, index)
        parsed_entries.append(parsed)
        counts[parsed.status] = counts.get(parsed.status, 0) + 1
        reason_counts[parsed.reason] = reason_counts.get(parsed.reason, 0) + 1
        if (
            parsed.status == "accepted"
            and parsed.score is not None
            and (selected_score is None or parsed.score > selected_score)
        ):
            selected_index = parsed.index
            selected_score = parsed.score
            selected_method = "max_valid_score"

    return SeverityParseDiagnostic(
        status="accepted" if selected_index is not None else "no_valid_severity",
        selected_index=selected_index,
        method=selected_method,
        score=selected_score,
        counts=counts,
        reason_counts=dict(sorted(reason_counts.items())),
        entries=parsed_entries,
    )


def select_max_valid_severity(diagnostic: SeverityParseDiagnostic) -> float | None:
    return diagnostic.score
