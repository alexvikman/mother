# Security

## Reporting a problem

Please report security problems in private, not in a public issue: [report a vulnerability](https://github.com/alexvikman/mother/security/advisories/new). Say what you found, which version of Mother and macOS it is about, and how to see it happen if you can. Mother has one maintainer, who answers as soon as possible. Fixes come in a normal release.

Only the latest version gets fixes. **Check for Updates…** in Mother's menu installs it.

## What Mother protects

- **The helper has as few rights as possible.** It is the only part that starts as root. It opens the network for reading and becomes the user `nobody` before it reads anything that strangers have sent. By then it has also shut itself in a sandbox without files, network, programs or system services, so that a mistake in how it reads packets gives as little as possible. What can be had is what it sees itself, which is the network. It hands out names and facts, never packets, and only to the Mother that installed it or a newer release signed with the release key. A second process of it tells which sockets there are on the whole Mac, also those of other users. It gives up its rights in the same way, and never reads a packet. The kernel tells it which program is asking. When it is installed, root copies only its contents and checks that it is the one Mother asked for.
- **What is saved is encrypted**, with a key that the helper keeps where only root can read it, and only gives to Mother. Without the helper it is in the keychain, where another program can replace it.
- **No program gets to know anything without your yes**, which lasts until that program ends. Those you let in can only read. They can suggest rules, and each needs a yes of its own, in a question that Mother writes from what the rule does.
- **Updates are signed.** Mother only installs a version whose checksums are signed with the release key. The private key is only on GitHub, where each use needs the owner's approval. Someone who can push code or change a release cannot make an update that Mother accepts. This protects updates. The first copy you download is only checked if you do it by hand, as the README tells.

- **Mother sends as little as possible.** On its own it only asks GitHub for new versions. If you turn on lists of trackers and harmful sites, it fetches those from GitHub and abuse.ch too. The lists are read as text from a stranger: only names are taken from them, and a list that does not look right is not used. Your key to abuse.ch is encrypted like the history and never sent anywhere else, also if the server points to another place. Tracing a route sends small packets to the server you chose, when you ask for it.

## What it does not protect against

- **Your own account.** A program that runs as you can change `Mother.app`, if it lies where you can write. A changed Mother gets nothing from the helper, but could ask you for the password to be let in. It can also throw the history away, and change the settings and the lists of trackers and harmful sites, so that something goes unmarked or no notification comes. Without the helper, it can read what is saved from then on if it replaces both the history and its key with its own.
- **A Mother from elsewhere.** Mother is not signed with a Developer ID, so macOS cannot tell who made it. Only install it from this repository's releases, or build it yourself.
- **An assistant that you have allowed.** Whatever can make it ask Mother, or run code in it, can also read the answer. Mother refuses programs started with the known settings for that, but cannot know all ways, so it asks you about each new session.
- **Malware with control over the kernel**, which can hide from every program on the Mac. Mother tells if the protections against it are turned off, but not whether it has happened.
