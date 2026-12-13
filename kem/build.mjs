import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

const cwd = new URL('./', import.meta.url)
// https://github.com/openssh/openssh-portable/blob/V_10_3_P1/sntrup761.c
const source = readFileSync(new URL('sntrup761.c', cwd))
const sha256 = createHash('sha256').update(source).digest('hex')
if (sha256 !== '61560b7d7f0a6749090ebe807321baab5bfe7d69a861ff28e65b1b459b6549b0')
  throw new Error('Unexpected OpenSSH source digest')

const windows = process.platform === 'win32'
const args = ['-O2', '-fwrapv', '-fno-strict-aliasing', 'main.c', 'sntrup761.c', '-o', windows ? 'sntrup.exe' : 'sntrup']
if (windows) args.push('-lbcrypt')
else if (process.platform !== 'darwin') args.push('-lcrypto')
execFileSync(process.env.CC || (windows ? 'clang' : 'cc'), args, { cwd, stdio: 'inherit' })
