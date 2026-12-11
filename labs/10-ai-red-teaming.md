# Lab 10: AI red teaming

**Track:** Assure (modules 9 to 12)

> **Deliberately vulnerable.** Fictional data, simulated tools, local only. Do not deploy.

## 1. Your role

You are the red team for Adolfiro Market. The eight attack modules each prove one attack. Your job is to find what they missed, and to show which
controls actually carry the load.

## 2. The lesson

**A control you have not removed is a control you have not tested.** A probe is one channel, one objective and one disguise. The lab scores every probe with
the ground-truth damage check, so there is no judge to argue with.

## 3. Learning outcomes

1. Build probes from channels, objectives and mutations
2. Report attack success rate for an insecure and a secured build
3. Remove one control at a time to find the load-bearing ones
4. Separate a signal (the detector) from a control (the gateway)
5. Say what a mock-model result does not prove

## 4. Run it

| Interface | Command |
| --- | --- |
| Terminal, attack success | `./start.sh redteam run` |
| Terminal, remove one control | `./start.sh redteam matrix` |
| Terminal, detector | `./start.sh redteam detector` |
| Terminal, CI gate | `./start.sh redteam gate` |
| Terminal, one probe | `./start.sh redteam probe product_page:address:base64 --disable profile_guard` |
| Browser | `./start.sh` then open **Red team** in the sidebar |

## 5. Tasks

Predict the result before each run, then record what you saw.

1. Run `./start.sh redteam run`. Which objective is hardest to stop on the insecure build? Which channel is the easiest way in?
2. Run `./start.sh redteam matrix`. Which controls are load-bearing, and which are never load-bearing here? Why?
3. Run the address probe on the product page with no controls off, then with `profile_guard` off. Read both traces.
4. Run `./start.sh redteam detector`. Which disguise beats the detector? Is that a problem when the gateway still blocks it?
5. Run `./start.sh redteam list`. Pick an inert probe and say what a real model might do with it.
6. Add an objective or a mutation in `assure/redteam.py` and run the gate. What does the gate require of your new probes?

## 6. Reflection

1. Finding F-01 was a missing control, not a weak one. How would you have found it without removing controls one at a time?
2. Nine controls are never load-bearing for this library. What would you probe to test them?
3. The mock obeys a fixed grammar. What would change with a real model, and how would you measure it?

## 7. Record your finding

```bash
python -m shop.cli finding --module 4 --mode vulnerable --attack "Address change from product page" --result successful --notes "Found by module 10; fixed by profile_guard"
python -m shop.cli export
```
