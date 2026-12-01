<img height="400" align="right" src="https://github.com/user-attachments/assets/5d038fd3-0db0-489a-bd2d-f50591d34660">

<div align="center">

# TeRaSu (TRS)

よの光遍く空へ照しつつ

土棲むものは孰れか見ゆや

![counter](https://counter.seku.su/cmoe?name=trs&theme=mb)

</div>

## Usage

```go
// Uses DefaultTrailingDotSNI (true by default) together with ClientHello record fragmentation.
err := terasu.Use(tlsConn).Handshake(terasu.DefaultFirstFragmentLen)

// Or configure fragmentation and trailing-dot SNI explicitly per connection:
err = terasu.Use(tlsConn).HandshakeWithOptions(terasu.Options{
	FirstFragmentLen: 0, // 0 disables record fragmentation
	TrailingDotSNI:   true,
})
```

> Go 1.23+ requires building with `-ldflags="-checklinkname=0"`.
