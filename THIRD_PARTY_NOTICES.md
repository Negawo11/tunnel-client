# Third-party notices

## OpenSSH portable 10.3p1

[kem/sntrup761.c](kem/sntrup761.c) is an unmodified copy of
[sntrup761.c from OpenSSH tag V_10_3_P1](https://github.com/openssh/openssh-portable/blob/V_10_3_P1/sntrup761.c).
Its header states “Public Domain” and credits Daniel J. Bernstein,
Chitchanok Chuengsatiansup, Tanja Lange, and Christine van Vredendaal.

The [upstream LICENCE](https://github.com/openssh/openssh-portable/blob/V_10_3_P1/LICENCE)
is [included in full](kem/OpenSSH-LICENCE.txt) to preserve the project's notices,
including the two-clause BSD terms in section 6. It also covers other OpenSSH
components that this client does not include.

Keep the original header in source copies. Include this notice and
`kem/OpenSSH-LICENCE.txt` with source distributions and with the documentation
or other materials accompanying binaries that contain this code.

## Node.js runtime dependencies

The client installs [jose](https://github.com/panva/jose/blob/v6.2.2/LICENSE.md)
and [Zod](https://github.com/colinhacks/zod/blob/v4.3.6/LICENSE) separately.
If bundling copies of these packages, include their MIT license texts and
copyright notices from `node_modules/jose/LICENSE.md` and `node_modules/zod/LICENSE`.
