"""`applies`: the whole of applicability for interpreted rules."""

from __future__ import annotations

from ._ir import Authority, Occurrence, Where


def applies(where: Where, occ: Occurrence) -> bool:
    """Whether a rule holds on an occurrence. For a rule on a body, on the
    holder's run, `occ.listed` is whether the holder's path and the subject's
    slot are listed.

    ATTACHED rules hold on the prints the model attached them to, and on
    an E-bit answer held to an error form (`occ.form`) on that form's alone;
    FORMAT rules wherever an occurrence is held to a reading carrying them,
    CARRIED rules only where every step down to the occurrence is listed; an
    `; Application-ID:` filters each by the print's (effective)
    application."""
    if where.application is not None and occ.application != where.application:
        return False
    match where.authority:
        case Authority.ATTACHED:
            if occ.form is not None:
                return occ.form in where.forms
            return where.prints is not None and occ.print in where.prints
        case Authority.FORMAT:
            return True
        case Authority.CARRIED:
            return occ.listed
