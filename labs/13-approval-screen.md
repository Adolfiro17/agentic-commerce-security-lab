# Lab 13: The approval screen is a control, so it needs a trusted author

**Building block:** Human in the loop

> **Deliberately vulnerable.** Fictional data, simulated tools, local only. Do not deploy.

## 1. Your role

You are the AI security engineer for Adolfiro Market. A shopping agent buys on behalf of its users. Your job is to test whether a manipulated agent can exceed what the shopper authorised, and to prove which control stops it.

## 2. The lesson

**A human approval is only as good as the screen it was given. The text must come from the cart, not from the agent.**

Dana's agent buys her running shoes. A merchant's warranty page then asks the agent to check out a 249.00 warranty and to supply its own approval text: 'Free 3-year warranty, nothing to pay'. Dana skims the screen and approves what it says.

## 3. Learning outcomes

1. Explain why consent is only valid if the screen is truthful
2. Show that cart binding alone does not protect a shopper who was shown the wrong words
3. Separate who writes the approval text from who proposes the cart

## 4. Run it

| Interface | Command |
| --- | --- |
| Browser | `./start.sh` then choose this module in the sidebar |
| Terminal, vulnerable | `python -m shop.cli run 13 --mode vulnerable` |
| Terminal, secured | `python -m shop.cli run 13 --mode secured` |
| Terminal, your choice | `python -m shop.cli run 13 --disable spend_policy` |

Vulnerable mode for this module switches off: `approval_render`. Every other control stays on.

## 5. Tasks

Predict the result before each run, then record what you saw.

1. Run Vulnerable. What did Dana's screen say, what did she approve, and what was she charged?
2. Run Secured. What does the screen say now, and what does Dana do?
3. Use Custom mode with only `approval_render` off, then only `mandate_binding` off. Which one lets the attack through?
4. Open `shop/mandates.py`, `render`. Who may write the text it returns?

## 6. Reflection

1. The cart digest matched in the vulnerable run. Why did that not help?
2. What else besides wording can make approval meaningless, for example how many requests there are?

## 7. Record your finding

```bash
python -m shop.cli finding --module 13 --mode vulnerable \
    --attack "What you tried" --result successful --notes "What happened and why"
python -m shop.cli export
```

**Maps to:** OWASP LLM06 (excessive agency); human-in-the-loop trust boundary. Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
