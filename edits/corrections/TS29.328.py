"""Corrections for 3GPP TS 29.328 — see docs/corrections.md."""

from seanchai.dad.corrections import (
    Accept,
    Correction,
    element_row,
    information_elements,
)

CORRECTIONS = [
    Accept(
        id="user-identity-content-unattached",
        rule="elements-unattached",
        target=information_elements("7.1.1"),
        expect="table 7.1.1 names no command; a correction names the one it describes",
        reason="table 7.1.1, 'User Identity content', tabulates the User Identity"
        " information element, 'IMS Public User Identity, Public Service Identity,"
        " MSISDN or External Identifier according to the conditions described in"
        " table 7.1.1' (clause 7.1), which tables 6.1.1.1, 6.1.2.1, 6.1.3.1 and"
        " 6.1.4.1 map to User-Identity in Sh-Pull, Sh-Update, Sh-Subs-Notif and"
        " Sh-Notif: four commands, where a table names one",
        versions="18.2.0..19.2.0",
    ),
]

# Table 6.1.3.1 breaks the AVP's name with a space, 'One-Time- Notification',
# which the extractor keeps as printed text, no AVP; TS 29.329 clause 6.3.22
# defines One-Time-Notification, which the SNR's body prints and clause
# 6.1.4.1 here spells so.
_ONE_TIME = element_row(
    information_elements("6.1.3.1"), "One time notification (See 7.16)"
)
_ONE_TIME_REASON = (
    "table 6.1.3.1 prints the AVP as 'One-Time- Notification', a space"
    " breaking its name; TS 29.329 clause 6.3.22 defines"
    " One-Time-Notification, which the SNR's body prints"
)
CORRECTIONS += [
    Correction(
        id="sh-subs-notif-one-time-notification-printed",
        target=_ONE_TIME,
        field="printed",
        expect="One-Time- Notification",
        replace=None,
        reason=_ONE_TIME_REASON,
        versions="18.2.0..19.2.0",
    ),
    Correction(
        id="sh-subs-notif-one-time-notification-avp",
        target=_ONE_TIME,
        field="avps",
        expect=(),
        replace=("One-Time-Notification",),
        reason=_ONE_TIME_REASON,
        versions="18.2.0..19.2.0",
    ),
]
