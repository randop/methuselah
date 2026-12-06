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
finds an error; warnings alone exit successfully.

On an interactive terminal, findings are colored. Set `NO_COLOR` or
`TERM=dumb` to disable that, and note that redirected output is always plain.
