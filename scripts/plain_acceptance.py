"""Controlled adapter for an already reviewed batch. No live CLI and no persisted grants."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path

from local_l2_profile import profile
from plain_batch import DEVICES, STATE, schedule, validate
from plain_device import MODELS, Phone
from plain_host import inspect_apk
from plain_preflight import check, preflight
from plain_report import Matrix
from plain_shark import Listener, child


def execute(scope, approved, revoked, targets, originals, floors, tmp, password, channel, destination):
    """Called by the trusted test operator only after M5 approval and independent baseline checks.

    Inputs are passed in memory. The device selectors, TLS material and approval are never
    reconstructed from a command, archived directory or a previous set of counters.
    """
    validate(scope, approved, revoked)
    check(set(targets) == set(originals) == set(floors) == set(DEVICES))
    check(len(set(targets.values())) == 2)
    check(scope.control == channel[0].getsockname()[1])
    preflight()
    check(inspect_apk(tmp) == scope.apk and not (STATE / scope.batch.hex).exists())
    phones = {d:Phone(targets[d],d,scope) for d in DEVICES}
    for d, phone in phones.items():
        check(phone.baseline() == originals[d])
    matrix = Matrix("device",scope.apk,floors)
    active = None
    listener = None

    with ExitStack() as packages, ExitStack() as stack:
        @contextmanager
        def launch(first):
            nonlocal active, listener
            device = first.device
            phone = phones[device]
            if active is None:
                # The journal is already exclusive. Neither phone may collect until both
                # installations have succeeded. Only the active phone gets USB mappings.
                for target in reversed(DEVICES):
                    validate(scope, approved, revoked)
                    packages.enter_context(phones[target].installed_batch(originals[target]))
            if active != device:
                stack.close()
                validate(scope, approved, revoked)
                check(first.process == 0)
                binding = profile(MODELS[device],int(phone.adb("shell","getprop","ro.build.version.sdk")))
                proc = stack.enter_context(child(tmp,"PlainHost",tmp,str(scope.port)))
                listener = Listener(proc,password,binding)
                check(listener.port == scope.port)
                stack.enter_context(phone.connected())
                active = device
            with phone.launch(first,channel,listener) as peer:
                yield peer

        fd = os.open(Path(destination),os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="ascii") as output:
            try:
                schedule(scope,approved,revoked,launch,matrix.accept,uncertain=matrix.uncertain)
            finally:
                try:
                    try:
                        stack.close()
                    finally:
                        packages.close()
                    matrix.data["clean"] = all(p.baseline() == originals[d] for d,p in phones.items())
                finally:
                    json.dump(matrix.data,output,separators=(",",":"))
                    output.flush()
                    os.fsync(output.fileno())
    check(matrix.data["clean"])
    return matrix.count


if __name__ == "__main__":
    # Report only offline readiness. Command-line arguments never grant real access.
    import sys
    if len(sys.argv) != 1:
        sys.exit(2)
    preflight()
    print("Offline checks passed. No device grant.")
