"""AU_MEDICARE layouts: the card layout with spaces, the unspaced form, and look-alikes.

Issue #35. Report #4 measured that the recogniser did not fire on the layout printed on the
card, four digits, five digits, one digit ("4655 04518 5"), on any of 2,000 synthetic clinic
notes (reports/findings/FINDINGS-2026-10.md section 3). These tests hold that layout, the
layouts that already matched, and digit groups that must not take the label.

Every number is synthetic. The numbers in SPACED_FIXTURE were generated from a fixed seed with a
ninth digit that satisfies the modulus-10 rule Presidio's AuMedicareRecognizer applies, so they
are the shape a real card has. RAGLeakGuard itself does not validate that digit: see
test_check_digit_is_not_validated.
"""
import pytest

pytest.importorskip("presidio_analyzer")
pytest.importorskip("spacy")

SPACED = "4655 04518 5"      # card layout 4-5-1, the Report #4 example
UNSPACED = "4655045185"      # the same ten digits with no separators
LEGACY = "46550451 8 5"      # 8-1-1, the layout the original pattern was written for

# Labelled fixture: ten spaced card numbers, two per permitted first digit (2 to 6).
SPACED_FIXTURE = [
    "2721 44668 3", "3369 37355 3", "4752 14454 5", "5054 42237 3", "6477 56678 4",
    "2651 84730 4", "3754 14530 1", "4399 74653 7", "5372 69192 3", "6144 47345 4",
]

# Sentence contexts (the benchmark's AU_MEDICARE templates). The last one carries no
# "Medicare" context word, so the pattern has to stand without the context boost.
TEMPLATES = [
    "Medicare {id} verified at check-in.",
    "Claim lodged against Medicare number {id}.",
    "Card sighted: {id}, expiry next year.",
]


def _detect(text, locale="au"):
    from ragleakguard.detect import detect
    return detect(text, locale=locale)


def _medicare(text, locale="au"):
    return [f for f in _detect(text, locale) if f["type"] == "AU_MEDICARE"]


def _assert_fully_labelled(text, number):
    """One AU_MEDICARE finding covers the whole number and nothing else overlaps it."""
    start = text.index(number)
    end = start + len(number)
    findings = _detect(text)
    overlapping = [f for f in findings if f["start"] < end and start < f["end"]]
    assert [(f["type"], f["start"], f["end"], f["text"]) for f in overlapping] == [
        ("AU_MEDICARE", start, end, number)
    ]
    assert overlapping[0]["score"] >= 0.9
    # Masking the finding's span removes every digit of the number.
    masked = text[:start] + "#" * (end - start) + text[end:]
    assert masked[start:end] == "#" * len(number)
    assert not any(ch.isdigit() for ch in masked[start:end])


@pytest.mark.parametrize("number", [SPACED, UNSPACED, LEGACY])
def test_each_layout_is_labelled_and_fully_covered(number):
    _assert_fully_labelled(f"Patient on Medicare {number} attended today.", number)


def test_spaced_layout_golden_finding():
    # Deterministic golden record for the Report #4 example, with the context word present.
    text = f"Patient on Medicare {SPACED} attended today."
    assert _medicare(text) == [
        {"type": "AU_MEDICARE", "start": 20, "end": 32, "score": 1.0, "text": SPACED}
    ]
    # The sentence holds no other digit, so masking the finding leaves none visible.
    masked = text[:20] + "#" * 12 + text[32:]
    assert not any(ch.isdigit() for ch in masked)


def test_spaced_layout_recall_on_labelled_fixture():
    # Recall guard: every spaced number, in every context, is labelled AU_MEDICARE in full.
    missed = []
    for number in SPACED_FIXTURE:
        for template in TEMPLATES:
            text = template.format(id=number)
            found = _medicare(text)
            if [f["text"] for f in found] != [number]:
                missed.append(text)
    assert not missed, f"{len(missed)} of {len(SPACED_FIXTURE) * len(TEMPLATES)} missed: {missed}"


def test_spaced_layout_wins_the_overlap_with_phone():
    # Before the fix the spaced number was reported only as PHONE_NUMBER at the 0.4 floor.
    text = f"Medicare {SPACED}, mobile 0412 345 678."
    by_text = {f["text"]: f["type"] for f in _detect(text)}
    assert by_text[SPACED] == "AU_MEDICARE"
    assert by_text["0412 345 678"] == "AU_PHONE"


def test_spaced_layout_is_off_without_the_au_pack():
    assert _medicare(f"Patient on Medicare {SPACED} attended today.", locale=None) == []


@pytest.mark.parametrize("look_alike", [
    "1655 04518 5",    # first digit 1: outside the 2 to 6 range the pattern accepts
    "7655 04518 5",    # first digit 7
    "0655 04518 5",    # first digit 0
    "4655 0451 5",     # nine digits (4-4-1)
    "4655 045188 5",   # eleven digits (4-6-1)
    "4655 04518 55",   # a second trailing digit (4-5-2)
    "14655 04518 5",   # a leading extra digit (5-5-1)
    "4655-04518-5",    # hyphens: not a layout this pattern claims
    "4655  04518  5",  # doubled spaces
])
def test_similar_looking_invalid_numbers_are_not_labelled(look_alike):
    assert _medicare(f"Patient on Medicare {look_alike} attended today.") == []


@pytest.mark.parametrize("split", [
    "4655\n04518 5",      # line break after the first group
    "4655 04518\n5",      # line break before the last digit
    "4655\n04518\n5",     # each group on its own line
    "4655\r\n04518 5",    # Windows line break
    "4655\t04518\t5",     # tab-separated columns
    "4655\u00a004518\u00a05",  # non-breaking spaces
])
def test_groups_split_across_lines_are_not_joined(split):
    # The card layout is one line with ordinary spaces. Digit groups that only sit near each
    # other, on separate lines or in separate columns, are not one Medicare number.
    assert _medicare(f"Patient on Medicare {split} attended today.") == []


@pytest.mark.parametrize("text", [
    "My mobile is 0412 345 678, text anytime.",
    "Call the clinic on 02 9412 5678 to confirm.",
    "Reception is (03) 9012 3456, ask for Dana.",
    "Or +61 412 345 678 for the on-call nurse.",
    "Bookings line 1300 975 707.",
    "Best callback number is (415) 555-0132, afternoons only.",
    "Card on file 4111 1111 1111 1111, exp 09/27.",
    "Tax file number 123 456 782 on file.",
    "Supplier ABN 51 824 753 556.",
    "DOB 06/06/1949, postcode 2949.",
    "Dispensed 4000 units on 2026 visits; 5 repeats.",
])
def test_other_digit_groups_are_not_labelled_medicare(text):
    assert _medicare(text) == []


def _mask(text, findings, threshold=0.4):
    """Character mask as Report #4 defines it (reports/findings/src/scam_kit.py, `redact`):
    every character covered by a finding at or above the actionable score is removed, and each
    covered run is replaced by the label or labels that covered it. RAGLeakGuard has no
    redaction command of its own; this is the rule its findings were measured with."""
    actionable = sorted((f for f in findings if f["score"] >= threshold),
                        key=lambda f: (f["start"], f["end"]))
    covered = [False] * len(text)
    for f in actionable:
        for k in range(max(0, f["start"]), min(len(text), f["end"])):
            covered[k] = True
    out, i = [], 0
    while i < len(text):
        if not covered[i]:
            out.append(text[i])
            i += 1
            continue
        j = i
        while j < len(text) and covered[j]:
            j += 1
        labels = []
        for f in actionable:
            if f["start"] < j and i < f["end"] and f["type"] not in labels:
                labels.append(f["type"])
        out.append("<" + "|".join(labels) + ">")
        i = j
    return "".join(out)


def test_masking_removes_the_whole_number_and_keeps_the_surrounding_text():
    # detect() output through the Report #4 mask: every finding is applied, not only the
    # Medicare one, so anything else the scan touched would show up in the expected text.
    text = f"Patient on Medicare {SPACED} attended today."
    masked = _mask(text, _detect(text))
    assert masked == "Patient on Medicare <AU_MEDICARE> attended today."
    assert not any(ch.isdigit() for ch in masked)
    # Before the fix the same sentence masked to "... Medicare <PHONE_NUMBER> ...".
    assert _mask(text, _detect(text, locale=None)) == "Patient on Medicare <PHONE_NUMBER> attended today."


def test_check_digit_is_not_validated():
    # Known limitation, recorded so a change is deliberate: the recogniser matches the shape
    # only. The spaced example with its ninth digit altered (8 -> 7) is still labelled.
    # A check-digit gate would be a separate detection-policy change (issue #35, out of scope).
    altered = "4655 04517 5"
    assert [f["text"] for f in _medicare(f"Patient on Medicare {altered} attended today.")] == [altered]
