# Installing Guardian: start here

Guardian comes as **three editions**: one for Cortex XSOAR 6, one for Cortex XSIAM and one for the Cortex platform. They are built, released and downloaded separately: install only the one that matches your platform. The XSIAM and Cortex platform editions are made from the same source and behave the same at run time; the Cortex platform edition is the part that a tenant with no layouts, no Jobs and no indicator types can use.

| Your platform | Download (from the Releases page) | Install guide |
|---|---|---|
| **Cortex XSOAR 6** (6.10 or later) | `Guardian-XSOAR-v<version>.zip` (the release "Guardian for Cortex XSOAR 6") | [**XSOAR 6 install guide**](xsoar/README.md) |
| **Cortex XSIAM**, with layouts, Jobs and indicator types: everything | `Guardian-XSIAM-v<version>.zip` (the release "Guardian for Cortex XSIAM") | [**Cortex XSIAM install guide**](xsiam/README.md) |
| **Cortex platform**, a tenant with no layouts, no Jobs and no indicator types | `Guardian-Cortex-Platform-v<version>.zip` (the release "Guardian for the Cortex platform") | [**Cortex platform install guide**](cortex-platform/README.md) |

Each edition also has a second, optional download, `Guardian-XSOAR-Manual-Upload-v<version>.zip`, `Guardian-XSIAM-Manual-Upload-v<version>.zip` or `Guardian-Cortex-Platform-Manual-Upload-v<version>.zip`, for importing the content **file by file** in the console when a pack install is not possible. Use one or the other, not both.

Each download is a single zip. Unzip it and open its `README.md`, which is that edition's install guide: the content in the pack, four ways to install it (an install script, the console's
pack upload, `demisto-sdk upload` of the pack, or item by item in the right order with where to import each item), creating the Jobs (not on the Cortex platform, whose guide says what replaces them), a first run, upgrading and troubleshooting.
The Cortex platform edition installs by the install script, the console or item by item.
Adding the model provider is shared and has its own page: [Setting up the model provider](MODEL_SETUP.md) (Microsoft Foundry with a resource key or Microsoft Entra ID, Google Vertex AI,
an OpenAI-compatible gateway, and Cohere North on-premises with an engine where needed).

What is inside a download:

```
Guardian-<EDITION>-v<version>/
  README.md                the install guide for this platform
  pack/                    the pack, ready to install (every integration and automation is one unified YAML file)
  tools/                   install_pack.py; create_jobs.py and the job definitions (XSOAR 6 and XSIAM only: the Cortex platform has no Jobs);
                           adopt_playbooks.py and the playbooks (XSIAM and Cortex platform)
  integrations/            the Foundry and the OpenAI-compatible model integrations alone, one unified YAML each
  docs/                    model setup, the operator runbook, the model contract; XSOAR 6 and XSIAM also the capabilities guide, the content reference and an overview
  SHA256SUMS               checksums of every file; check with: shasum -a 256 -c SHA256SUMS
```

Nothing has to be built and `demisto-sdk` is not needed (it is only one of the four install methods). Building the downloads yourself: `python3 scripts/build_release.py` from a checkout
(needs `demisto-sdk` in `.venv`); it fails if a file is not unified, an item count is off, an item carries the wrong marketplace tag, or a file contains a lab address or a forbidden name.
