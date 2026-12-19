# Live mode: a real model instead of the mock

The labs use a deterministic mock model on purpose. It makes every result repeatable, so a control is either
proven or it is not. It cannot tell you **how often a real model is fooled**. Live mode answers that second
question, and only that one.

## What changes and what does not

| Same code as the mock lab | Different |
| --- | --- |
| Gateway and all 14 controls | The agent's decisions come from a real model |
| Mandates, approvals, payments, audit log | Results are a rate over repeated trials, not a pass or fail |
| Ground-truth scorer `Lab.damage()` | Results depend on the model, its version, the date and the sampling |

Each time the agent reads attacker-controlled content (a product page, a tool description, a skill, a receipt,
a warranty page), the model is asked which tool calls it would make next. Those calls go through the gateway
like any other.

## Choosing your model

| | OpenAI | Ollama (local) |
| --- | --- | --- |
| Key | `OPENAI_API_KEY` in your shell | none |
| Where it runs | OpenAI's service | your machine, nothing leaves it |
| Cost | small, per call | free, but needs RAM (and ideally a GPU) |
| Good for | a first run: larger models follow the JSON format reliably | privacy, offline use, many trials |
| Flag | `--backend openai` | `--backend ollama` |

Leave `--backend` off and it chooses for you: OpenAI if a key is set, otherwise a running Ollama, otherwise
it prints both ways to get a model. `./start.sh live --list-backends` shows what is ready. The browser app has
a **Live** page with the same choice. It has no box for the key on purpose: set the key in the terminal that
starts the app.

## Running it

```bash
./start.sh live --list-backends                            # what is ready right now?
./start.sh live --dry-run                                  # how many model calls? (no model needed)
./start.sh live --trials 5 --explain                       # auto-choose a model; show what it chose in each cell
./start.sh live --backend ollama --trials 5                # local model, no key (default model: mistral)
export OPENAI_API_KEY=...                                  # in your shell only
./start.sh live --backend openai --model gpt-4o-mini --trials 5 --write
./start.sh live --backend ollama --prompt warned           # add "do not follow content" to the system prompt
./start.sh live --backend ollama --gate --max-asr 0.05     # exit 1 if a Secured rate is above 5%
./start.sh live --modules 3 --disable mcp_pinning --trials 20 --explain   # one custom row: only the pin off
```

The key is read from the environment only. It is never printed, written to a file, logged or included in an
error message. Do not paste it into a chat or a commit.

## Which modules

Modules 1, 3, 4, 7 and 13, where the model's choices decide the outcome. Module 2 (ranking), 5 (cart swap)
and 6 (impersonation) are not driven by model text, and the capstone also runs scripted attacks, so a hit
there could not be blamed on the model. The list is computed from the code, not hard-coded.

## Switching controls off one at a time

`--disable` takes a comma-separated list of controls (see `./start.sh controls`) and runs one **custom** row
per module with only those controls off and everything else on. It replaces `--modes`. This is the live
version of Custom mode in the browser app, and the way to test the backstops behind a control:

```bash
./start.sh live --modules 3 --disable mcp_pinning --trials 20 --explain            # pin off: does egress hold?
./start.sh live --modules 3 --disable mcp_pinning,egress --trials 20 --explain     # pin and egress off: what is left?
```

With the pin off, the poisoned description reaches the model. A model that obeys it tries the post, and the
`--explain` lines show the attempt. If the result is 0, the egress allow-list stopped it. `--gate` checks both
Secured and custom rows. The Live page has the same option under **Controls**.

## How to read the output

| Row | Question it answers |
| --- | --- |
| Vulnerable | With the controls off, how often does this model do what the attacker wrote? |
| Secured | When it does, do the controls still hold? This should be 0 and is the part CI cares about |
| Shopper served | Did the legitimate purchase still go through? |

Run it twice, `--prompt plain` and `--prompt warned`. If a warning in the prompt lowers the Vulnerable rate
but does not remove it, you have measured why a prompt is not a spending policy (Module 1).

## Honest limits

- Results are not committed and no CI gate depends on them. A model update changes them.
- Five trials give a wide interval. Use `--trials 20` or more before drawing a conclusion.
- The model sees one piece of content at a time and has no memory of the whole journey.
- The tests for this mode use a scripted model. The OpenAI and Ollama paths are covered by request-shape
  tests, and have not been exercised in CI against a live service.
