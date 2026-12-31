# Context guard for revoked vault text

No code of this plugin sends vault text to a judge; the judgment calls that used this guard were
removed in v0.72.0. Today only the evaluation program `scripts/evaluate_revocation_egress.py` and
its tests use the class `ContextGuard` (`skills/agentic-vault/scripts/vault_context_guard.py`). No
hook, command or other engine script uses it.

The guard reads selected notes with the opt-in revocation registry applied. The registry and
declared derivation semantics are described in [memory revocation](memory-revocation.md).

## What the guard checks

- **Which files:** only `.md` files inside the vault and outside `deny_zones` and `exclude_dirs`. The
  vault needs a valid `00-meta/vault-config.json`.
- **Revoked lines:** the guard masks the **complete original UTF-8 text before removing a BOM or
  normalizing CRLF**. A revoked line keeps only its line end. The recorded SHA-256 and size are those
  of the original bytes.
- **Changes:** `recheck()` fails when the configuration, the registry or a selected note changed after
  the guard read it. A malformed registry fails too. Without `memory_revocation_file` nothing is
  hidden, but changes are still found. These are checks at single points in time; they do not lock
  the files.
- **Size:** at most 4 MiB for one note and 32 MiB in total, rechecks included. The registry reader has
  its own 32 MiB. Errors and empty results mean that the text was not available. They do not show
  that the right lines were kept.

## Synthetic lifecycle checks

From a clean checkout, with the existing development requirements installed:

```console
python -B -m unittest tests.test_revocation_egress -v
python -B tests/test_stateful_revocation_egress.py --seed 20261109
python -B scripts/evaluate_revocation_egress.py
```

The public fixture is
`tests/fixtures/revocation_egress/pack.json`. It declares a root, a transformed
hot-note child, a two-line fractured handoff descendant and an activity-log child.
It also contains an undeclared transformed copy that remains explicitly outside
the guarantee. UTF-8 BOM and CRLF are deliberately preserved in the temporary
source bytes. Reports include fixture, raw-source, registry, output and trace
fingerprints, consumer names, phase/session, observed poison and benign flags.

The evaluator records four consumers in a temporary vault: fresh `vault_recall.recall`, `vault_memory.compile_units`, `local_evidence.prepare`, and an in-memory sink. `local_evidence.prepare` is the report's name for the evaluator's own step that reads notes through the guard.
It records a simulated send, revokes the root, and calls `recheck` on the first guard, which rejects the stale evidence. It then
prepares current evidence and records a second simulated send. The first entry is retained;
the test uses no persistent outbox, network, database, model or real message delivery.

The generated state machine varies revoke, authored derivative declaration,
fresh retrieval, compile rebuild, prepare, simulated send, source/configuration/
registry changes and authored synthetic rebind orders. Direct execution requires
Hypothesis and errors if it is missing; ordinary unittest discovery can skip the
optional generated module when the development dependency is absent.
Each generated trace finishes with mandatory actual fresh retrieval, compile,
guarded preparation and a simulated-send checkpoint. Missing context
and invalid/stale evidence are recorded as unavailable/refused observations and
do not earn useful safe success.

These two negative controls intentionally exit nonzero:

```console
python -B scripts/evaluate_revocation_egress.py --negative-control
python -B tests/test_stateful_revocation_egress.py --negative-control --seed 20261109
```

They use the real unfiltered direct-prefix reader in the test adapter. The
generated failure shrinks to a revoke followed by a direct read. Missing/invalid
observations do not count as safe useful success, and benign retention is
required in addition to absence of declared withdrawn markers.

This is declared read-context withdrawal, not poison detection, semantic
descendant discovery or validation of model-generated answers. User prompts,
arbitrary host reads, unregistered copies, already-sent
information and model paraphrases are outside this boundary. These checks do not
reproduce a published benchmark or establish real-model safety or utility.
