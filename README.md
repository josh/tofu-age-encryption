# tofu-age-encryption

tofu-age-encryption provides an external encryption method for [OpenTofu](https://opentofu.org/) using [age](https://age-encryption.org/).

OpenTofu encrypts state with a symmetric key derived from a shared passphrase that every operator must share and rotate together. This project replaces that workflow with age's asymmetric key pairs so operators can keep private keys, specify their own recipients, and rotate access without redistributing a secret.

## Usage

1. Provide the age recipient and identity file using either environment variables or CLI flags:

   Environment variables:
   - `AGE_IDENTITY_FILE` (alias: `AGE_KEY_FILE`): path to your age identity file
   - `AGE_IDENTITY` (alias: `AGE_KEY`): age identity string; supports `file:PATH`, `cmd:COMMAND`, and `command:COMMAND`
   - `AGE_IDENTITY_COMMAND` (alias: `AGE_IDENTITY_CMD`): command whose output is the age identity
   - `AGE_RECIPIENT` or `AGE_RECIPIENTS`: comma-separated list of age recipients
   - `AGE_RECIPIENTS_FILE`: path to a file with newline-separated age recipients

   The following `SOPS_`-prefixed variables are also supported as aliases for compatibility with tools that expect them:
   - `SOPS_AGE_KEY_FILE`: alias for `AGE_IDENTITY_FILE`
   - `SOPS_AGE_KEY`: age identity string
   - `SOPS_AGE_KEY_CMD`: alias for `AGE_IDENTITY_COMMAND`
   - `SOPS_AGE_RECIPIENTS`: alias for `AGE_RECIPIENT`/`AGE_RECIPIENTS` (values from both variables are merged; duplicates are ignored)

   CLI flags:

- `--identity-file`: path to your age identity file
- `--identity`: age identity string or `file:PATH`, `cmd:COMMAND`, `command:COMMAND`
- `--identity-command`: command whose output is the age identity
- `--recipient`: may be provided multiple times or as a comma-separated list of recipients
- `--recipients-file`: path to a file with newline-separated age recipients

2. Configure OpenTofu to use the external method. For multiple recipients, build the command dynamically:

```hcl
terraform {
  encryption {
    method "external" "age" {
      encrypt_command = concat(
        ["tofu-age-encryption", "--encrypt"],
        flatten([for recipient in local.age_recipients : ["--recipient", recipient]])
      )
      decrypt_command = ["tofu-age-encryption", "--decrypt", "--identity", nonsensitive(var.age_identity)]
    }

    state {
      method   = method.external.age
      enforced = true
    }

    plan {
      method   = method.external.age
      enforced = true
    }
  }
}

locals {
  age_recipients = [
    "KEY_A",
    "KEY_B",
    "KEY_C",
  ]
}

variable "age_identity" {
  type      = string
  sensitive = true
}

resource "random_pet" "example" {}

output "pet" {
  value = random_pet.example.id
}
```

3. Run OpenTofu as usual. The state and plan files are encrypted with the given age recipients:

```sh
$ tofu init
$ tofu apply
```

## Post-quantum keys

age's original X25519 keys (`age1...`) are not secure against future quantum computers, and state files tend to live for a long time. `age-keygen` 1.4.0 and later generates post-quantum keys by default; on age 1.3 use `age-keygen -pq`. Post-quantum recipients (`age1pq1...`) and identities (`AGE-SECRET-KEY-PQ-1...`) work everywhere a classic key does.

- Post-quantum and classic recipients cannot be mixed. Encryption fails if the recipient list contains both, and most plugin recipients count as classic.
- To migrate, replace every recipient with a post-quantum one and keep both the old and new identities in your identity file. The next `tofu apply` rewrites the state for the new recipients. Older copies of the state, such as backend versions and backups, stay encrypted to the old keys.
- Tagged hardware recipients (`age1tag1...` and the post-quantum `age1tagpq1...`) are encrypted with the stanza format introduced in age 1.4.0. Update the hardware plugin that holds the identity before relying on them, since older plugins cannot decrypt it.

Set `AGE_PQC_REQUIRED` to refuse keys that are not post-quantum. It takes the same values as the `age` command:

- `ALLOW_INSECURE` (default): no restriction
- `ALLOW_ONLY_DECRYPT`: refuse to encrypt to recipients that are not post-quantum
- `YES`: also refuse to decrypt state that was encrypted to them

OpenTofu saves state after it applies changes, so an encryption failure during `tofu apply` leaves the new state unsaved. After setting `AGE_PQC_REQUIRED` or changing recipients, run `tofu plan -out=tfplan` first: with plan encryption configured as above, it fails before anything is changed.

## Manual state recovery

If the `tofu-age-encryption` binary is unavailable, you can decrypt an existing state file using common command-line tools:

```sh
jq --raw-output '.encrypted_data' terraform.tfstate | base64 --decode >state.age
age --decrypt --identity key.txt state.age >state.json
jq . state.json
```

This process does not require `tofu-age-encryption` and can be used to recover the plain text state for backup or debugging. State encrypted to post-quantum recipients needs age 1.3.0 or later.
