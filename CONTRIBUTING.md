# Contributing to certpush

**You can help, and small contributions count.** certpush renews HTTPS
certificates on devices that can't do it themselves. The most useful thing
right now is someone running it on a device we can't test in CI and telling
us how it went. After that, the most useful things are new devices and bug
fixes. A typo fix or a clearer sentence in the docs is welcome too.

## Two easy ways in

1. **Try it on a device and report back.** Run certpush on a lab unit or a
   device you can afford to restart, then
   [file a hardware test report](https://github.com/dalali/certpush/issues/new?template=hardware-test-report.yml).
   A report that says "it failed at step X" helps as much as one that says
   it worked. A successful report can support a "community tested" label in
   the README for a device not already verified on real software.
2. **Send a pull request** with a fix, a test or a new device. If you're
   not sure about an idea, open an issue first and ask.

## Sending a pull request

If you haven't sent one before:

1. Fork the repository on GitHub, then clone your fork.
2. Make a branch: `git switch -c fix-ilo-timeout`.
3. Set your commit identity to your GitHub handle and your GitHub no-reply
   address, so no real email ends up in the history. (The no-reply address
   hides your email only: the name you set, and anything you write in a
   commit, stay visible.) Your no-reply
   address is shown under "Keep my email addresses private" on
   [github.com/settings/emails](https://github.com/settings/emails):

   ```sh
   git config user.name "your-github-handle"
   git config user.email "12345678+your-github-handle@users.noreply.github.com"
   ```

4. Make your change, with tests, and run the checks below.
5. Push the branch to your fork and open a pull request against `main` of
   `dalali/certpush`.

Work that only lives in your fork never reaches the project or its users,
so please open the pull request, even if it's not finished. A draft is fine.

## Checks to run before you push

```sh
git remote add upstream https://github.com/dalali/certpush.git   # once
git fetch upstream
gofmt -l .                # should print nothing
go vet ./...
go vet -tags e2e ./...
go test ./...
bash .github/pii-check.sh upstream/main HEAD
```

The last one is the same check CI runs on every pull request. It looks at
the commits between the project's current `main` and your branch, which is
why it uses `upstream/main` rather than your fork's `main`, which may be
behind. It refuses
commits whose author isn't a no-reply address, and commits that add an
email address outside the example domains (`example.com`, `.test` and the
like).

It reads text files, file names and the plain text in binary files
(ASCII, Latin-1 and UTF-16). It doesn't open compressed or encoded content:
ZIP-based files such as docx, xlsx, odt and jar, gzip and other archives,
compressed PDF streams, compressed PNG text chunks, or base64 inside a
binary file. Keep such files out of the repository, or check them by hand.

## Adding a device

A device ("provider") is one package under `devices/<name>/`:

- It implements `certpush.Uploader` (certpush sends the certificate and
  key) or `certpush.CSRDevice` (the device makes its own key and CSR). Both
  are in [certpush.go](certpush.go).
- It has a `Config`, a `New`, a `ConfigFromEnv` that reads
  `CERTPUSH_<NAME>_*` with `internal/envcfg`, and an `EnvVars` list.
  [devices/fortigate](devices/fortigate) and [devices/redfish](devices/redfish)
  are good examples to copy.
- If its login can be tried without changing anything, it implements
  `certpush.LoginChecker` too, so a wrong password doesn't cost a
  certificate.
- Every call comes from the vendor's official documentation, with a link in
  a comment next to it.
- Tests run it against a fake device, not a real one: `net/http/httptest`
  for HTTP APIs, `internal/sshx/sshxtest` for SSH, or a fuller fake in
  `internal/fakedev` with the test script in `internal/devtest`
  ([how to add a case](docs/mocked-devices.md)). They cover a first run, a
  renewal, a refused login and an API error, and they check that errors
  never echo a password, token or private key.
- Register it in [devices/devices.go](devices/devices.go) with an honest
  test level. A device you've only checked against the docs is
  `DocsChecked`. Add a row to the README and to [VALIDATION.md](VALIDATION.md)
  saying how it was checked.

If you only have the device and not the time to write a provider, a hardware
test report or an issue with the vendor's API docs is a fine start.

## Nothing copied from a vendor

This is the project's strictest rule: nothing copied from a vendor's
software or product goes into certpush. That means no vendor code or
scripts (decompiled, extracted or translated included), no firmware or
image files, no web pages, schemas or API spec files, no device output
(API answers, CLI transcripts, logs, screenshots), even shortened or with
secrets removed, and no manual text, logos or icons. Write fakes, tests
and docs in your own words from the vendor's public documentation, and cite
the page in a comment. If you're unsure whether something counts, leave it
out and say so in the pull request. A pull request that breaks this rule
isn't merged.

## What to leave out

Never put these in code, tests, commit messages, issues or pull requests:
passwords, API keys and tokens, private keys, your real hostnames, IP
addresses and email addresses. Tests use generated keys and names like
`fw01.example.test`. In an issue, say in your own words what happened
instead of pasting output or logs: which step, and what kind of error.

## Credit

You keep credit for what you contribute. Pull requests are squash-merged,
so `main` gets one commit per pull request rather than your separate
commits; that commit lists you as its author or as a co-author, your pull
request stays on GitHub under your handle, and the README names contributed
providers. For example, the
HPE iLO 4 provider is credited there to karegyudon, who wrote it and ran it
on a real iLO 4.

## License

certpush is MIT licensed. By sending a pull request you agree that your
contribution is released under the same license.
