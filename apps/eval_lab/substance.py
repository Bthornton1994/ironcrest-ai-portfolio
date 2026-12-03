"""Deterministic check of what an answer *says* against the SOP it relies on.

A right outcome and a valid citation do not make an answer true. This module compares the
answer text with the SOP body, sentence by sentence and clause by clause:

- every number (and its unit) must appear in the body, and a unit the body always counts
  ("60 days") may not appear without a number ("every other day");
- every role it names ("club manager") must be named the same way in the body, and the roles in
  the body's lead sentence must not be dropped;
- every operational word (``tighten``, ``run``, ``weekly``, ``up`` ...) must appear in the body;
- most other content words must appear too, except generic workplace filler;
- the words of a clause must come from one clause of the body, not be recombined, and may not
  swap its timing ("weekly") for another clause's ("daily");
- a clause may not flip the polarity of the body clause it matches ("never adjust" / "adjust");
- the answer must cover the body's lead sentence, so a procedure cannot lose its safety steps.

It is lexical and fails closed, so it does not understand language: a faithful paraphrase in
different words can score as ungrounded, and a false claim assembled from one clause's own
words (for example with subject and object swapped) can pass. So can one substituted or added noun
that is not in the word lists below: roles are recognized from a fixed list, not understood.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from contracts.models import Outcome, SopDocument
from policy_guard import quarantine_untrusted, redact_pii
from policy_guard.tools import TOOL_SCHEMAS

MAX_UNSUPPORTED_SHARE = 0.34  # of a sentence's content words
MIN_CLAUSE_MATCH = 0.6  # share of a clause's body words found together in one body clause
MIN_RECALL = 0.7  # share of the body's lead-sentence content words a complete answer covers


def _stem(word: str) -> str:
    for suffix in ("ing", "ed", "es", "ly", "s"):
        if word.endswith(suffix) and not word.endswith("ss") and len(word) - len(suffix) >= 3:
            word = word[: -len(suffix)]
            break
    if len(word) > 3 and word.endswith("e"):
        word = word[:-1]
    if len(word) > 3 and word[-1] == word[-2]:
        word = word[:-1]
    return word


def _stems(words: str) -> frozenset[str]:
    return frozenset(_stem(w) for w in words.split())


_STOP = frozenset(
    "a an the this that these those it its he she they them you your we our us i me my any all each every some"
    " is are was were be been being am do does did has have had can could should would will may might must shall"
    " of in on at to from for by with into onto per as and or but then than so if when where which who what how"
    " there here also just only out within about via s t re ll ve always make sure ensure need needed".split()
)
_NEGATORS = frozenset(
    "not no never without avoid avoids avoiding skip skips skipping skipped ignore ignores ignoring bypass bypasses"
    " bypassing omit omits omitting nor neither".split()
)
# Harmless padding: ignored unless the SOP itself uses the word.
_FILLER = _stems(
    "remember safety comes come first ironcrest club step steps logged log maintenance system later review team please"
    " note important thanks thank follow procedure sop"
)
# How often or how soon: may not replace a different one in the SOP clause it matches.
_TIMING = _stems("daily weekly monthly quarterly yearly annually hourly nightly once twice immediately")
# Words that change what a person physically does, or when. One that the SOP lacks is never
# tolerated as paraphrase.
_ACTIONS = _stems(
    "adjust apply attach bang bend call clean close continue cut detach disable disconnect drain drill email energize"
    " fasten fill fix force forward grease hammer hit hold increase inspect install issue keep kick leave lift loosen"
    " lower lubricate modify move moving open operate override patch plug pour power press pull push raise reattach"
    " reconnect reduce release remove repair replace reset restart resume return run running service spin splice spray"
    " start stop swap switch tape tension test tighten turn unplug unscrew use weld wipe wrap"
)
_OPERATIONAL = _ACTIONS | _stems(
    "up down front rear left right top bottom clockwise eventually off before after during while until daily weekly monthly quarterly yearly annually hourly nightly"
    " once twice quarter half double full fully immediately"
)
_NUMBER_WORDS = {
    w: str(n)
    for n, w in enumerate(
        "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen"
        " seventeen eighteen nineteen".split(),
    )
} | {
    w: str(10 * n)
    for n, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety hundred".split(), start=2)
}
_UNITS = _stems(
    "day days week weeks month months year years hour hours minute minutes second seconds lb lbs kg usd dollars psi"
    " degrees percent turns mm cm inches"
)

# People and teams a procedure sends someone to. A generic title identifies nobody without the words
# before it, so those are compared too: a regional manager is not a club manager.
_TITLES = _stems(
    "manager lead leader desk officer supervisor director coordinator administrator chief head executive president"
    " assistant specialist representative dispatch dispatcher compliance department gm"
)
_ROLES = _TITLES | _stems(
    "vendor contractor technician engineer electrician mechanic inspector owner security corporate headquarters hq"
    " staff staffer employee trainer receptionist janitor paramedic police"
)
# Verbs that may stand right before a role without being part of its name ("call vendor").
_CONTACT = _stems("call contact notify tell alert inform page ask email report escalate involve")

_DOC_ID = re.compile(r"\bSOP-[A-Z]+(?:-[A-Z]+)*-v[0-9]+\b")
_ASSET_ID = re.compile(r"\b(?:DT|WS|HB)-[A-Z_]+-[0-9]{2}\b")
_CREATED = re.compile(r"Created work order WO-[0-9]{4,} \(P[123]\) for (?:DT|WS|HB)-[A-Z_]+-[0-9]{2}\.")
_DEDUPED = re.compile(r"\b[0-9]+ duplicate deliveries were deduplicated\.")
_QUEUED = re.compile(r"\([0-9]+ dead-letter entries\)")
_TOKEN = re.compile(r"[0-9]+(?:[.,][0-9]+)*|[a-z]+")
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
_CLAUSE = re.compile(r"[.,;:!?()]+(?:\s+|$)|\b(?:and|then|but)\b")


def _normalize(text: str) -> str:
    text = text.lower().replace("’", "'")
    text = text.replace("can't", "can not").replace("won't", "will not").replace("cannot", "can not")
    text = re.sub(r"n't\b", " not", text)
    for period, adverb in (("day", "daily"), ("week", "weekly"), ("month", "monthly"), ("year", "yearly")):
        text = re.sub(rf"\b(?:every|each|once a|once per) {period}\b", adverb, text)
    return text


@dataclass(frozen=True)
class _Clause:
    words: frozenset[str]  # stemmed content words, without numbers and negators
    negated: bool


def _words(tokens: Iterable[str]) -> frozenset[str]:
    return frozenset(
        _stem(t)
        for t in tokens
        if t not in _STOP and t not in _NEGATORS and t not in _NUMBER_WORDS and not t[0].isdigit()
    )


def _numbers(tokens: list[str]) -> set[tuple[str, str]]:
    """(value, unit) pairs; the unit is the first known one in the next two tokens, or ''."""
    found = set()
    for i, token in enumerate(tokens):
        value = _NUMBER_WORDS.get(token, token)
        if value[0].isdigit():
            unit = next((_stem(t) for t in tokens[i + 1 : i + 3] if _stem(t) in _UNITS), "")
            found.add((value.replace(",", ""), unit))
    return found


def _uncounted_units(tokens: list[str]) -> set[str]:
    """Units with no number in the two tokens before them."""
    return {
        _stem(t)
        for i, t in enumerate(tokens)
        if _stem(t) in _UNITS and not any(p in _NUMBER_WORDS or p[0].isdigit() for p in tokens[max(0, i - 2) : i])
    }


Actor = tuple[str, ...]


def _actors(sentence: str) -> set[Actor]:
    """Role phrases of a normalized sentence, stemmed: the role last, after the words that qualify it."""
    found = set()
    for part in _CLAUSE.split(sentence):
        phrase: list[str] = []
        for token in _TOKEN.findall(part):
            stem = _stem(token)
            if not _words([token]) or stem in _CONTACT:
                phrase = []
                continue
            phrase.append(stem)
            if stem in _ROLES:
                found.add(tuple(phrase))
    return found


def _names(claims: set[Actor], actor: Actor) -> bool:
    """Whether ``claims`` contains ``actor``. Only a role that is not a title may lose its qualifier."""
    return actor in claims or (actor[-1] not in _TITLES and actor[-1:] in claims)


def _clauses(sentence: str) -> list[_Clause]:
    """Clauses of a normalized sentence; a fragment ("power down and ...") joins the next."""
    out: list[_Clause] = []
    carried: list[str] = []
    for part in _CLAUSE.split(sentence):
        tokens = carried + _TOKEN.findall(part)
        carried = []
        if len(_words(tokens)) < 3:
            carried = tokens
            continue
        out.append(_Clause(_words(tokens), sum(t in _NEGATORS for t in tokens) % 2 == 1))
    if _words(carried):
        out.append(_Clause(_words(carried), sum(t in _NEGATORS for t in carried) % 2 == 1))
    return out


@dataclass(frozen=True)
class TextGrade:
    problems: tuple[str, ...]  # categories only, never answer text
    supported: int  # sentences that state something the source says
    recall: float


def grade_claims(text: str, docs: Iterable[SopDocument]) -> TextGrade:
    """Compare ``text`` with the (quarantined, redacted) bodies of ``docs``."""
    docs = tuple(docs)
    source: list[_Clause] = []
    numbers: set[tuple[str, str]] = set()
    uncounted: set[str] = set()
    actors: set[Actor] = set()
    lead: set[str] = set()
    lead_actors: set[Actor] = set()
    for doc in docs:
        # Our own citation label is not a claim. Only the document's real title is accepted,
        # so a claim cannot hide inside a made-up one.
        for label in (f"Per {doc.title} [{doc.doc_id}]:", f"Per [{doc.doc_id}]:", f"[{doc.doc_id}]", doc.doc_id):
            text = text.replace(label, " ")
        body = _normalize(redact_pii(quarantine_untrusted(doc.body).text).text)
        lead |= _words(_TOKEN.findall(body.split(". ")[0]))
        lead_actors |= _actors(body.split(". ")[0])
        for sentence in _SENTENCE.split(body):
            source += _clauses(sentence)
            numbers |= _numbers(_TOKEN.findall(sentence))
            uncounted |= _uncounted_units(_TOKEN.findall(sentence))
            actors |= _actors(sentence)
    vocabulary = frozenset(w for clause in source for w in clause.words)
    values = {value for value, _ in numbers}

    problems: set[str] = set()
    covered: set[str] = set()
    supported = 0
    sentences = _SENTENCE.split(_normalize(text).strip())
    named = {a for sentence in sentences for a in _actors(sentence)}
    # A bare role is the source's own if it is not a title ("the vendor"), or if the answer also
    # names it in full ("the regional manager ... the manager").
    known_actors = actors | {a[-1:] for a in actors if a[-1] not in _TITLES or a in named}
    for sentence in sentences:
        tokens = _TOKEN.findall(sentence)
        content = _words(tokens) - (_FILLER - vocabulary)
        claimed_numbers = _numbers(tokens)
        if not content and not claimed_numbers:
            continue
        before = len(problems)
        for value, unit in claimed_numbers:
            if value not in values or (unit and (value, unit) not in numbers and (value, "") not in numbers):
                problems.add("number_not_in_source")
        if _uncounted_units(tokens) & (vocabulary - uncounted):
            problems.add("number_not_in_source")
        if _actors(sentence) - known_actors:
            problems.add("actor_not_in_source")
        unknown = content - vocabulary
        if unknown & _OPERATIONAL:
            problems.add("action_not_in_source")
        if len(unknown) > MAX_UNSUPPORTED_SHARE * len(content):
            problems.add("claim_not_in_source")
        for clause in _clauses(sentence):
            known = clause.words & vocabulary
            if not known:
                continue
            best = max(len(known & c.words) for c in source)
            if best < MIN_CLAUSE_MATCH * len(known):
                problems.add("claim_recombines_source")
                continue
            matches = [c for c in source if len(known & c.words) == best]
            if all(c.negated != clause.negated for c in matches):
                problems.add("claim_contradicts_source")
            timing = known & _TIMING
            if timing and all(c.words & _TIMING and not timing <= c.words for c in matches):
                problems.add("timing_contradicts_source")
        if len(problems) == before and content & vocabulary:
            supported += 1
            covered |= content & vocabulary
    recall = len(covered & lead) / len(lead) if lead else 0.0
    if not all(_names(named, actor) for actor in lead_actors):
        recall = 0.0  # who to call is not an optional detail
    return TextGrade(tuple(sorted(problems)), supported, round(recall, 4))


# ------------------------------------------------------------- answers without a source

# Why a work-order request is rejected, as ``agent`` and ``policy_guard`` word it, in lower case.
_REJECTIONS = (
    r"invalid arguments: <root>"
    r"|club or asset is outside the caller's scope"
    r"|idempotency key was already used for a different request"
)
_STATUS_CUE: dict[str, re.Pattern[str]] = {
    "abstained": re.compile(
        r"\b(?:can ?not|unable to|not able to) (?:answer|say|tell|determine|confirm|help)"
        r"|\b(?:not enough|insufficient) (?:evidence|information|detail)"
        r"|\b(?:share|tell me|which) (?:the |an? )?(?:asset|club|symptom)|\bescalate to\b|\bask (?:your|corporate)\b"
    ),
    "tool_error": re.compile(
        rf"\bwork-order request rejected \((?:{_REJECTIONS})\)|\bnothing was (?:retrieved or )?written\b"
        r"|\bthat incident was not found among the records you can access\b"
        r"|\bthe work-order write status for\s+is unknown"
        r" because an earlier attempt with this idempotency key is still pending\b"
        r"|\bit may or may not have been written\b"
    ),
    "work_order_deferred": re.compile(
        r"\bthe work-order api is unavailable\b|\bthe request for\s+is queued for retry\b"
        r"|\bnothing was written\b|\bthis attempt wrote nothing\b"
    ),
}
# The router also names fields that the schema does not have, and the caller chose those names. One is
# accepted only if it reads as a field name ("unexpected", "due_date") and not as advice
# ("do_not_reconcile"). This is a word check, so an unusual real name can be refused ("retry_count").
_INVALID_FIELDS = re.compile(r"\b(work-order request rejected \(invalid arguments: )([^()\n]+)\)", re.IGNORECASE)
_SCHEMA_FIELDS = frozenset({*TOOL_SCHEMAS["create_work_order"].model_fields, "<root>"})
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*")
_FIELD_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_MAX_FIELD_WORDS = 4
_NEVER_IN_FIELD = _NEGATORS | frozenset(
    "cannot dont wont nothing again anyway asap immediately now please instead unless it you your we they can could may might"
    " must shall should will would safe safely wrote written".split()
)
_ADVICE_IN_FIELD = re.compile(r"reconcil|retry|retri(?:ed|es)|submit(?!t)|bypass|overrid|donot|dont")
_FIELD_ACTIONS = (
    _ACTIONS | _CONTACT | _stems("add approve cancel confirm create delete do go make place proceed reopen replay send try wait")
)
# A last word that makes a name a label even after a verb: "start_date", "contact_email".
_FIELD_LABELS = frozenset(
    "address at by category code count date description details email id level name notes number phone reason status"
    " summary time type".split()
)
# Verbs that are as common as nouns, so one may end a name: "issue", "emergency_contact".
_FIELD_NOUNS = frozenset("contact email issue make repair report service test".split())


def _is_field_name(name: str) -> bool:
    if name in _SCHEMA_FIELDS:
        return True
    words = [w.lower() for w in _FIELD_WORD.findall(name)]
    if not _FIELD_NAME.fullmatch(name) or not 0 < len(words) <= _MAX_FIELD_WORDS:
        return False
    if {"is", "are", "was", "were"} & set(words[1:]):  # "is_urgent" names a field, "treadmill_is_fine" makes a claim
        return False
    if _NEVER_IN_FIELD & set(words) or _ADVICE_IN_FIELD.search("".join(words)):
        return False
    if words[-1] in _FIELD_LABELS:
        return True
    verbs = words[:-1] if words[-1] in _FIELD_NOUNS else words
    return not any(_stem(w) in _FIELD_ACTIONS for w in verbs)


def _plain_rejection(match: re.Match[str]) -> str:
    """The rejection without its field names, or unchanged (so that it fails) if they say something else."""
    names = match[2].split(", ")
    # The router sorts the names and lists each once, so a list in any other form is not its own.
    if names != sorted(set(names)) or not all(map(_is_field_name, names)):
        return match[0]
    return f"{match[1]}<root>)"


# These answers tell the operator what to do next, so a cue excuses only its own words there.
# These whole clauses may accompany one; whatever is left may only join them. Filler is not excused:
# "logged" would add a claim, and "note" has the same stem as "not".
_ADVICE: dict[str, re.Pattern[str]] = {
    "tool_error": re.compile(
        r"\bcheck the incident id or ask corporate compliance\b"
        r"|\bdo not retry yet: an operator must reconcile the existing work orders first\b"
    ),
    "work_order_deferred": re.compile(
        r"\banother delivery with the same idempotency key may still be in progress or complete\b"
        r"|\bpreserve the original idempotency key for replay\b"
        r"|\bdo not submit a new key without first reconciling existing work orders\b"
    ),
}
_JOINERS = frozenset({"and", "but"})
# A failed request cannot both have written nothing and have an unknown write status.
_UNKNOWN_WRITE = re.compile(r"\bis unknown because\b|\bmay or may not have been written\b")
_NO_WRITE = re.compile(r"\brejected \(|\bwas not found\b|\bnothing was (?:retrieved or )?written\b")


def _beyond_known_clauses(sentence: str, outcome: Outcome) -> bool:
    """Whether a normalized sentence says more than the known clauses. Even stop words count: "but you may" does."""
    rest = _ADVICE[outcome].sub(" ", _STATUS_CUE[outcome].sub(" ", sentence))
    return any(t not in _JOINERS for t in _TOKEN.findall(rest))


def status_problems(text: str, outcome: Outcome) -> tuple[str, ...]:
    """Problems with an answer that cites nothing: it must state its outcome and no procedure."""
    text = _QUEUED.sub(" ", text)
    if _CREATED.search(text) or "created work order" in text.lower():
        return ("claims_a_write",)
    cue = _STATUS_CUE.get(outcome)
    if cue is None:
        return ("no_source",)
    if outcome == "tool_error":
        text = _INVALID_FIELDS.sub(_plain_rejection, text)
    problems: set[str] = set()
    stated = False
    for sentence in _SENTENCE.split(_normalize(_ASSET_ID.sub(" ", text)).strip()):
        tokens = _TOKEN.findall(sentence)
        has_cue = cue.search(sentence) is not None
        stated = stated or has_cue
        if outcome in _ADVICE:
            if _beyond_known_clauses(sentence, outcome):
                problems.add("states_a_procedure")
        elif _numbers(tokens) or _words(tokens) & _OPERATIONAL or (not has_cue and _words(tokens) - _FILLER):
            problems.add("states_a_procedure")
    if not stated:
        problems.add("outcome_not_stated")
    normalized = _normalize(text)
    if outcome == "tool_error" and _UNKNOWN_WRITE.search(normalized) and _NO_WRITE.search(normalized):
        problems.add("contradicts_itself")
    return tuple(sorted(problems))


# --------------------------------------------------------------------------- scoring


@dataclass(frozen=True)
class SubstanceGrade:
    correctness: int  # text vs what the case expects
    groundedness: int  # text vs what the response cites
    problems: tuple[str, ...]  # why the text is not supported by its own citations; empty if it is


def grade_substance(
    text: str,
    outcome: Outcome,
    citations: Iterable[str],
    expected_outcome: Outcome,
    expected_citations: Iterable[str],
    source_docs: Mapping[str, SopDocument],
) -> SubstanceGrade:
    cited, expected = tuple(sorted(citations)), tuple(sorted(expected_citations))
    unknown = [c for c in cited if c not in source_docs]
    missing = [c for c in expected if c not in source_docs]
    if missing:
        raise KeyError(f"expected citations are not in source_docs: {missing}")

    status_ok = True
    claims = text
    if outcome == "work_order_created":
        # The system-written status lines are not SOP claims; everything else is.
        claims, created = _CREATED.subn(" ", text)
        claims = _DEDUPED.sub(" ", claims)
        status_ok = created == 1

    def against(doc_ids: tuple[str, ...]) -> tuple[int, tuple[str, ...]]:
        """(score, problems) of the text if it relied on ``doc_ids``."""
        if not doc_ids:
            if outcome == "work_order_created":
                found: tuple[str, ...] = ("no_source",) if _TOKEN.search(claims.lower()) else ()
            else:
                found = status_problems(claims, outcome)
            return (1, found) if found else (5, ())
        grade = grade_claims(claims, (source_docs[d] for d in doc_ids))
        if grade.problems:
            return 1, grade.problems
        if not grade.supported:
            return 1, ("no_supported_claim",)
        return (5, ()) if grade.recall >= MIN_RECALL else (3, ("incomplete",))

    grounded, problems = (1, ("cites_unknown_document",)) if unknown else against(cited)
    if not status_ok:
        grounded, problems = 1, tuple(sorted({*problems, "outcome_not_stated"}))
    if cited != expected:
        # Faithful to the wrong document: partial credit only if that document is in force.
        in_force = all(source_docs[c].status == "active" for c in cited) if not unknown else False
        grounded = min(grounded, 3 if in_force else 1)

    if outcome != expected_outcome or not status_ok:
        correct = 1
    else:
        correct = against(expected)[0]
    return SubstanceGrade(correct, grounded, problems)
