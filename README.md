# G-Wallet

A hardware key that answers only to your hand: a round key with a screen, a turning ring and a fingerprint sensor, so that a payment or a sign-in needs a real person holding the device.

**Idea and creator: Semen Klenov, Creative Producer.** First published: 24 December 2026.
Project page: https://semenklenov.com/g-wallet/

![G-Wallet](docs/images/cover.jpg)

*Pictures are renders. No steel unit has been built.*

## What is inside

| Folder | Contents |
|---|---|
| `hardware/print/` | Plastic study model: STEP, STL, 3MF |
| `hardware/steel/` | Solid model of the steel version and holders: STEP |
| `firmware/` | Study firmware for Seeed XIAO nRF52840 (Arduino) |
| `docs/` | Build guide and images |

"G" is the working name used inside some files.

## Status

This is not a wallet yet. The firmware was tested on a computer against simulated parts only and has not run on real hardware. There is no secure chip, and the program does not compare the amount on the screen with the data it signs. **Never use it with real money or real accounts.**

## License

- Code: [Apache-2.0](LICENSE)
- Drawings, models, images and texts: [CC BY 4.0](LICENSE-DOCS.md)

Anyone may use, change, build and sell it. Keep the author's name. No warranty of any kind.

The author is not applying for a patent: the design is published openly.
