# Security

## Reporting a problem

Please report security problems in private, not in a public issue: [report a vulnerability](https://github.com/alexvikman/mother/security/advisories/new). Say what you found, which version of Mother and macOS it is about, and how to see it happen if you can. Mother has one maintainer, who answers as soon as possible. Fixes come in a normal release.

Only the latest version gets fixes. **Check for Updates…** in Mother's menu installs it.

## What Mother protects

- **The helper has as few rights as possible.** It is the only part that starts as root. It opens the network for reading and becomes the user `nobody` before it reads anything that strangers have sent. It hands out names and facts, never packets. When it is installed, root checks that it is the one Mother asked for.
- **What is saved is encrypted**, with a key in the keychain that macOS only gives to Mother. No program may read it without your yes.
- **Updates are signed.** Mother only installs a version whose checksums are signed with the release key. The private key is only on GitHub, where each use needs the owner's approval. Someone who can push code or change a release cannot make an update that Mother accepts.

## What it does not protect against

- **Your own account.** A program that runs as you can change `Mother.app`, if it lies where you can write. It can also connect to the helper and see which names your apps ask for.
- **A Mother from elsewhere.** Mother is not signed with a Developer ID, so macOS cannot tell who made it. Only install it from this repository's releases, or build it yourself.
- **An assistant that you have allowed.** Whatever can make it ask Mother can also read the answer.
- **Malware with control over the kernel**, which can hide from every program on the Mac.
