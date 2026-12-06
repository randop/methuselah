# doctor

## Doctor

Run `methuselah doctor` to check the configuration, credential-file
permissions, GnuPG setup, graphical display, trusted CLI installations, pins,
signer policies, and the Yama ptrace restriction used by the AWS and Docker
helpers:

```bash
methuselah doctor
```

The doctor is read-only and never prompts for or decrypts credentials. It
reports warnings and errors with an explanation and exits non-zero when it
finds an error; warnings alone exit successfully. If a pin file is present,
Doctor checks each trusted installed CLI candidate against it. The runtime
checks the executable of the actual caller.

Doctor reports whether `DISPLAY` is configured for its X11 dialogs. It does
not connect to the display server. For Git credential files, ownership and
write permissions are hardening advice. AWS and Docker require the invoking
user to own the file and reject group or other write access.

Doctor also looks for the optional `methuselah-gpg-wrapper` and
`methuselah-ssh-wrapper` scripts in `PATH`. A wrapper that is present must be
a regular executable owned by you or root and not writable by group or
others. If either wrapper is installed, Doctor checks that `methuselah` in
`PATH` resolves to this executable, because the wrappers run it by name.

On an interactive terminal, findings are colored. Run
`NO_COLOR=1 methuselah doctor` or set `TERM=dumb` to disable color.
Redirected output is always plain.
