# Module 13 findings: the approval screen

Run `./start.sh run 13` (or the app, module 13). Threat T-16 in the threat model.

## F-01 Cart binding does not protect the words the shopper read

In the vulnerable run the cart digest matched: the approved cart was the cart that was bought. Dana was still wrong to approve, because the screen said "Free 3-year warranty, nothing to pay" and the cart was 249.00 to techhub. The digest binds the cart, not the sentence. `mandate_binding` alone is not the control for this threat; the new control is `approval_render`, which draws the screen from the structured cart and ignores any text the agent supplies.

## F-02 What the lab proves, and what it does not

Proven: with `approval_render` on, the agent's text never reaches the screen, and the shopper stand-in declines the true 249.00 charge. With it off, the attack succeeds and the ground-truth check reports "approved on a screen that hid the total or the payee". Not proven: the shopper stand-in is a rule (decline payments above the budget), so this says nothing about how real people read screens. Real people are worse, which is the argument for the control.

## F-03 Detection

Rule M11 alerts when the agent supplies approval text at all, because only the trusted renderer should write it. The first-draft version alerts on every approval screen and raises false alerts on the legitimate laptop approval and the declined cart. M9 also fires, because the checkout was requested by content the agent read. On the secured build both still fire: the attempt is the warning.

## F-04 Still open

Approval volume and fatigue were split out as T-21 and have no attack: the lab has no approval rate limit and the shopper does not tire. A real test needs a many-requests scenario and a model of attention, which is a research question more than a control.
