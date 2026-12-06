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

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:467c3dd464b28576e42403d2f4e27db07659b06437689048b568d991493fd0fa -->

Doctor reports whether `DISPLAY` is configured for its X11 dialogs. It does
not connect to the display server. For Git credential files, ownership and
write permissions are hardening advice. AWS and Docker require the invoking
user to own the file and reject group or other write access.

<!-- /coderabbit-ai-generated:v1 -->

On an interactive terminal, findings are colored. Run
`NO_COLOR=1 methuselah doctor` or set `TERM=dumb` to disable color.
Redirected output is always plain.
