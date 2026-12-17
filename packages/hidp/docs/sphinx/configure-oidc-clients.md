# Configure OIDC Clients

In addition to traditional username and password authentication,
HIdP supports authentication using OpenID Connect (OIDC).

HIdP has built-in support for both Google and Microsoft as OIDC providers,
and can be extended to support others.

## Quick Start

To enable OIDC authentication, you need to configure the OIDC clients in your Django settings.

```python
from hidp import config as hidp_config

from hidp.federated.providers.google import GoogleOIDCClient
from hidp.federated.providers.microsoft import MicrosoftOIDCClient

hidp_config.configure_oidc_clients(
    GoogleOIDCClient(client_id="your-client-id", client_secret="****"),
    MicrosoftOIDCClient(client_id="your-client-id"),
)
```

:::{important}
Never expose a client secret in the source code or client-side code. Use environment
variables or a secret management tool to store the client secret.
:::

:::{note}
It is strongly recommended to run the `refresh_oidc_clients_jwks` management command
after each deploy and at least once a day to ensure the JWKs are up to date.

See the documentation on [refreshing OIDC clients JWKs](project:management-commands.md#refresh_oidc_clients_jwks)
for more information.
:::

## Obtaining Client Credentials

To use Google and/or Microsoft as an OIDC provider, you'll need to create a "project" in
their respective online portals and configure the client with the correct credentials in HIdP.

### Google

Follow the instructions from Google on how to set up OpenID Connect on
the [Google Identity Platform](https://developers.google.com/identity/openid-connect/openid-connect).

Quick start:

1. Create a new project in the [Google Cloud Console](https://console.cloud.google.com/projectcreate),
   and make sure to select it as the active project. Skip this step if you already
   have a project.

2. Configure the [OAuth consent screen](https://console.cloud.google.com/apis/credentials/consent).
   This is required for the OAuth 2.0 flow. It is not possible to obtain OAuth 2.0
   credentials without configuring this.

:::{note}
Uploading a logo will require verification of the application. Avoid uploading a logo
if you are creating a test application.
:::

:::{note}
App domains and authorized domains are not required for testing. They can be left empty.
:::

3. [Obtain OAuth 2.0 credentials](https://console.cloud.google.com/apis/credentials/oauthclient)

   - Select "Web application" as the application type.
   - Configure the authorized redirect URI:

     `https://<domain>/login/oidc/callback/google/`

     Note: The redirect URI must be a valid *public* URL or localhost.
     For development use either localhost or a hosts file entry to
     map a public domain to a local development server.

:::{tip}
Use `local.<production-domain>` to avoid squatting on a real domain.
:::

  - Save the client ID and client secret, they will be required for the
    OpenID Connect client configuration.

In your Django settings, add the following:

```python
from hidp import config as hidp_config
from hidp.federated.providers.google import GoogleOIDCClient

hidp_config.configure_oidc_clients(
    GoogleOIDCClient(client_id="your-client-id", client_secret="****"),
)
```

:::{important}
Never expose the client secret in the source code or client-side code. Use environment
variables or a secret management tool to store the client secret.
:::

### Microsoft

Follow the instructions from Microsoft on how to set up OpenID Connect on the
[Microsoft Identity Platform](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc).

Quick start:

1. Register a new application in the [Entra portal](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade/quickStartType~/null/sourceType/Microsoft_AAD_IAM)

   - Set the application type to "Single Page Application".
     This enables the Code Flow with PKCE, and avoids the need for a client secret.
   - Pick the broadest account type possible (organization, personal, etc.)
   - Set the redirect URI to: https://<domain>/login/oidc/callback/microsoft/
     Private domains (e.g. *.local, *.test) are allowed.

In your Django settings, add the following:

```python
from hidp import config as hidp_config
from hidp.federated.providers.microsoft import MicrosoftOIDCClient

hidp_config.configure_oidc_clients(
    MicrosoftOIDCClient(client_id="your-client-id"),
)
```

An application for the accounts of one organisation (single tenant) cannot use the
`/common/` endpoints of Microsoft (error AADSTS50194). Pass the ID of its tenant, a
UUID or a verified domain name:

```python
MicrosoftOIDCClient(client_id="your-client-id", tenant_id="your-tenant-id")
```

(verified-email-addresses)=
## Verified email addresses

An account created by logging in with a provider must verify its email address, like
any other account, unless the provider is trusted to have verified it. Set
`trust_email_verified_claim` on a subclass of the client to trust the
`email_verified` claim of the provider: the account is then verified, and the user
logged in, right away.

```python
class TrustedGoogleOIDCClient(GoogleOIDCClient):
    trust_email_verified_claim = True
```

Some providers verify every address without sending the claim, such as the tenant of
an organisation in Microsoft Entra. Override `is_email_verified(*, claims,
user_info)` to decide:

```python
class OrganisationOIDCClient(MicrosoftOIDCClient):
    def is_email_verified(self, *, claims, user_info):
        return True
```

Trusting a provider never links an existing account: an email address with an
account still has to log in to it first, and link the provider.

(authentication-backends)=
## Authentication backends

`hidp.federated.auth.backends.OIDCModelBackend` logs in the user of an account of a
provider. A subclass can check or update the user with the claims of the provider,
for instance to sync groups, through the `claims` argument: the claims of the ID
token, completed with the user info.

```python
class GroupSyncBackend(OIDCModelBackend):
    def authenticate(self, request=None, claims=None, **credentials):
        user = super().authenticate(request, claims=claims, **credentials)
        if user is not None and claims is not None:
            sync_groups(user, claims.get("groups", []))
        return user
```

Django skips a backend that does not accept an argument. So that a subclass written
before this argument keeps working, no OIDC backend gets `claims` until they all
accept it, and system check `hidp.W002` warns about the ones that do not.

(oidc-authenticated-signal)=
## The tokens of the provider

A backend only gets the claims. To call an API of the provider for the user, for
instance to take over their profile photo from Microsoft Graph, connect a receiver
to the `hidp.federated.signals.oidc_authenticated` signal. It is sent when an
account of a provider authenticates a user: on each login, and on the first login
once its account is saved. Its arguments:

- `sender`: the class of the OIDC client
- `request`: the request of the login
- `user`: the authenticated user
- `provider_key`: the key of the provider
- `claims`: the claims of the ID token
- `user_info`: the user info of the provider
- `tokens`: the token response of the provider, with its `access_token`

```python
from django.dispatch import receiver

from hidp.federated.signals import oidc_authenticated


@receiver(oidc_authenticated)
def sync_photo(sender, user, provider_key, tokens, **kwargs):
    if provider_key == "microsoft":
        take_over_photo(user, tokens["access_token"])
```

The signal is also sent for a user whose email address is not verified yet, and who
is not logged in until they verify it. hidp keeps the tokens in the session only
between the callback of the provider and the login or registration step, like the
claims, and forgets them after that step.

`hidp.federated.flows.is_oidc_session(request)` tells whether the user of a session
logged in with a provider, for example for an OTP policy that leaves two-factor
authentication to the provider.

(adding-support-for-other-oidc-providers)=
## Adding support for other OIDC Providers

To support other OIDC providers, you can implement a custom client based on
the `OIDCClient` class configuring the required attributes.

:::{important}
HIdP only supports the Authorization Code flow. Other flows, like the Implicit flow,
are considered insecure and will not work.
:::

```{eval-rst}
.. autoclass:: hidp.federated.providers.base.OIDCClient
   :members:
```

:::{tip}
OpenID Connect configuration can usually be extracted from the provider's discovery
document, commonly found at: *https://**\<provider\>**/.well-known/openid-configuration*
:::

Make sure to register your custom client:
```python
from hidp import config as hidp_config

hidp_config.configure_oidc_clients(
    MyCustomOIDCClient(client_id="your-client-id"),
)
```

