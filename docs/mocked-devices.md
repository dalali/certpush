# Mocked devices: how to add a case

Many providers are tested against a mocked device: a small program in
[`internal/fakedev`](../internal/fakedev) that answers like the product's
public documentation says, keeps what it is given, and serves the certificate
it was given last. It runs inside `go test`, needs no account, download or
network, and a run takes seconds.

A mocked device shows that certpush does the right thing when a device
behaves as documented. It doesn't show how the product itself behaves, so it
never raises a provider's test level.

## Where a case goes

| You want to check | Add it to |
| --- | --- |
| a way the device can fail or refuse | a fault in `internal/fakedev/<device>.go`, and a line in `Failures` in `devices/<provider>/script_test.go` |
| an unusual certificate, for every provider | `certCases` in `internal/devtest/hard.go` |
| a wrong setting of one provider | `Settings` of `devtest.Harder` in the provider's tests |
| what one run leaves behind | a test of its own that starts the mocked device with `devtest.Start` |
| an answer that no device should give | a test of its own with `httptest` or a small `http.RoundTripper` |

## The pieces

- `devtest.Script` is the usual life of a certificate: first install, the
  same one again, renewals that change the key type, a slow device, runs
  cancelled at several moments, and each of the provider's `Failures`. After
  each failure the right certificate must be served, no secret may show in the
  error, and the next two runs must work.
- `devtest.Harder` runs about 70 harder cases: odd keys, chains, names, dates
  and file forms, two runs at once, a connection that breaks at any point,
  restarts and wrong settings. It uses the mocked device's settings alone:
  your own `CERTPUSH_*` variables are put aside. The two runs at once have
  clocks of their own when a provider's test gives each run another second,
  as NetScaler's does, so the same second needs a test of its own.
- `devtest.Steps` spoils every single step of a renewal, one at a time: the
  connection drops before or after it, the device refuses it, something
  strange or half an answer comes back, the run is cancelled there, the device
  restarts, or another run comes and goes in between. A mocked device with a
  `reboot` method comes back with what it had saved, as after a power cut, and
  nothing that it had planned happens any more. The others have no saved state:
  only their web servers restart, and the rest goes on. After each one a run that reports success has
  to have its certificate served, a definite failure has to have left the old
  one in use, and the next run has to work. A request or a command line that a
  provider gets later is covered without a new test. `With` repeats it all
  with a fault of the device, so that the clean-up after a failure is spoiled
  too, and `After` starts every renewal from a half-done one.
- `devtest.TrustErrors` checks that a failed certificate check keeps its kind
  in certpush's error and nothing of the device's.

## Add a fault

1. Find the page of the vendor's public documentation that describes it, if
   there is one.
2. Name the fault in the `Faults` list of the device's `register` call, with
   what it does.
3. Act on it where the device would: `if d.e.flt.on("my-fault") { ... }`.
   `cut(w)` drops the connection instead of answering. Put it after the
   change for "done, but the answer is lost", and before it for "never done".
4. Add it to `Failures`, with words the error must have. Set `ServesNew` when
   the new certificate is in use although the run failed.

```go
{Name: "answer lost", Fault: "import-cut", Want: "run certpush again", ServesNew: true},
```

## Add a device

Copy [`netscaler.go`](../internal/fakedev/netscaler.go), for a device that
serves the certificate elsewhere than on its management address, or
[`jetkvm.go`](../internal/fakedev/jetkvm.go), for the smallest one. One that
certpush manages with shell commands over SSH is a few lines in
[`sshhost.go`](../internal/fakedev/sshhost.go): its folders, its files, its
services and what each of them does. Its commands run in a small shell of our
own ([`hostshell.go`](../internal/fakedev/hostshell.go)), on files that are
only in memory. They start no program and reach no file of your computer. A
command that the shell doesn't know fails the test. Add it there when certpush
needs it. A device needs `ServeHTTP` and `env`, which returns the
settings that point certpush at it. Three more methods are optional:

- `reboot` puts back what the device had saved. `Restart` calls it, so a
  change that was never saved is gone, as it would be.
- `inventory` counts what certpush left on the device and lists what belongs
  to others. The harder cases then check that nothing piles up and that
  nothing of others goes away.
- `recover` does what certpush asks an administrator to do after a run whose
  end it couldn't see, such as putting a kept copy back. `asksRecovery` goes
  with it and knows the error that asks for it. After any other error, or
  without these two, the next run has to work by itself.

A command line (`shell` in
[`sshshell.go`](../internal/fakedev/sshshell.go)) also needs `refuse`, which
answers a line with the device's kind of error and does nothing.

Then give the provider a `script_test.go` with `devtest.Script` and
`devtest.Harder`.

## Rules

- **Our own words and code.** Nothing is copied from a product: no recorded
  answer, no error text, no file. Messages are our own and start with `fake:`.
  Where a page that anyone can read describes an answer, its address is in a
  comment at the top of the file.
- **Say what the documents leave open.** List it in the same comment, with
  what the mocked device does there. Every way in which a device could behave
  is worth a case, as a fault or a variant when there are several; the default
  is the stricter one. Such a case shows what certpush does then, and nothing
  about the product.
- **Log fixed words only.** A request's address, query and fields can hold
  anything, so the log names the requests it knows and nothing else.
- **Check something.** A test that only runs a line proves nothing: look at
  the certificate that is served, the error, or what is left on the device.
- **A bug in certpush gets a test that shows it,** marked
  `t.Skip("bug #<issue>: ...")`, or in the `Bugs` of `Harder` or `Steps`. For
  `Steps` it says what is wrong at which step, and everything else there is
  still checked. The fix takes the mark out. Until then the case counts as open, not as covered.

## Run them

```
go test ./devices/netscaler ./internal/fakedev
go test -cover ./devices/netscaler
go test -run TestHarderCases -v ./devices/netscaler
```
