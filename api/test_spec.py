"""Checks of sidecar.yml, Sidecar's HTTP API (requires PyYAML).

connect's api/check-routes.sh runs them after its own of bringyour.yml, and
sidecartest/specroutes holds the routes to each service's table.
"""

import re
import unittest
from pathlib import Path
from urllib.parse import urlparse

import yaml

METHODS = {"get", "put", "post", "delete", "patch", "head"}

# The routes that serve a caller without a credential.
OPEN_ROUTES = {
    "GET /.well-known/ur/id-jwks.json",
    "GET /compute/models/{sha256}/chunks/{n}",
    "GET /compute/models/{sha256}/index",
    "GET /compute/tiers",
    "GET /socket/keys",
    "GET /v1/collateral/{vendor}/{item}",
    "GET /v1/ur/listener",
    "HEAD /compute/models/{sha256}/chunks/{n}",
    "HEAD /compute/models/{sha256}/index",
    # the same list for everybody, kept for 5 minutes
    "GET /names/addresses-moved",
    # a case about a name, for somebody with no account: the case's key from their mail in place of a sign-in. A
    # network's side is only its owner's or a Team Admin's own sign-in, and neither a device's token nor a limited one.
    # The key alone takes no name (the mail about a name that waits has another), and what it did is mailed to them.
    "POST /names/case",
    "POST /names/case-act",
    # forms for anybody: limited by address, or by the network that is signed in. Neither moves a name: a person decides.
    "POST /names/claim",
    "POST /names/report",
    "POST /network/enroll",
    "POST /sidecar/close",
}


def load_spec():
    return yaml.load(
        Path(__file__).with_name("sidecar.yml").read_text(),
        Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader),
    )


def operations(spec):
    """Every operation, as (path, method, operation)."""
    return [
        (path, method, item[method])
        for path, item in spec["paths"].items()
        for method in item
        if method in METHODS
    ]


class DocumentTest(unittest.TestCase):
    """What holds of the whole document."""

    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.operations = operations(cls.spec)

    def test_every_operation_can_be_drawn_and_called(self):
        # what connect's api/redocly.yaml asks of an operation, for a checkout
        # without that tool
        tags = [tag["name"] for tag in self.spec["tags"]]
        schemes = self.spec["components"]["securitySchemes"]
        seen = set()
        for path, method, operation in self.operations:
            with self.subTest(path=path, method=method):
                self.assertRegex(operation["operationId"], r"^[a-z][A-Za-z0-9]*$")
                self.assertNotIn(operation["operationId"], seen)
                seen.add(operation["operationId"])
                self.assertTrue(operation["summary"].strip())
                self.assertEqual(1, len(operation["tags"]))
                self.assertIn(operation["tags"][0], tags)
                self.assertTrue(operation["responses"])
                for need in operation.get("security", self.spec["security"]):
                    self.assertLessEqual(set(need), set(schemes))
                named = set(re.findall(r"{([^}]*)}", path))
                given = [
                    self.resolve(parameter)
                    for parameter in [*self.spec["paths"][path].get("parameters", []), *operation.get("parameters", [])]
                ]
                self.assertEqual(named, {p["name"] for p in given if p["in"] == "path"})
                self.assertTrue(all(p["required"] for p in given if p["in"] == "path"))
        self.assertEqual(tags, list(dict.fromkeys(o["tags"][0] for _, _, o in self.operations)))

    def test_every_tag_says_what_it_is(self):
        for tag in self.spec["tags"]:
            with self.subTest(tag=tag["name"]):
                self.assertIn(len(re.findall(r"[.](?=\s|$)", tag["description"])), (1, 2, 3))

    def test_every_component_is_used(self):
        text = Path(__file__).with_name("sidecar.yml").read_text()
        for section, components in self.spec["components"].items():
            for name in components:
                with self.subTest(section=section, name=name):
                    if section == "securitySchemes":
                        used = any(name in need for _, _, o in self.operations for need in o.get("security", self.spec["security"]))
                    else:
                        used = f'"#/components/{section}/{name}"' in text or f"`{name}`" in text
                    self.assertTrue(used)

    def test_descriptions_read_as_written(self):
        # the three rules on descriptions of connect's api/redocly.yaml
        wildcard = re.compile(r"^(?:[^`]*`[^`]*`)*[^`]*?[A-Za-z][\w.]*[._]\*")
        placeholder = re.compile(r"^(?:[^`]*`[^`]*`)*[^`]*?<[a-z][a-z0-9_]*>")
        deployment = re.compile(r"(?<!sn/api/)(?<!sidecar/api/)\b[\w-]+\.ya?ml\b")

        def visit(value, at):
            if isinstance(value, dict):
                description = value.get("description")
                if isinstance(description, str):
                    with self.subTest(at=at):
                        if description.count("`") % 2 == 0:
                            self.assertIsNone(wildcard.match(description))
                            self.assertIsNone(placeholder.match(description))
                        self.assertIsNone(deployment.search(description))
                for key, child in value.items():
                    visit(child, f"{at}/{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    visit(child, f"{at}/{index}")

        visit(self.spec, "#")

    def resolve(self, value):
        while "$ref" in value:
            self.assertTrue(value["$ref"].startswith("#/"), value["$ref"])
            target = self.spec
            for part in value["$ref"][2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                self.assertIn(part, target, value["$ref"])
                target = target[part]
            value = target
        return value

    def test_local_references_resolve(self):
        def visit(value):
            if isinstance(value, dict):
                if "$ref" in value:
                    with self.subTest(reference=value["$ref"]):
                        self.resolve(value)
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(self.spec)

    def test_only_operations_no_client_calls_are_internal(self):
        # x-internal keeps an operation out of the published reference. All of
        # the gate's are between our services. The others are a page of ours
        # alone (paygo's switch and the broker's own paid entries), an enclave's
        # own token, a store that takes over a network's log, and the MLS routes
        # no deployment serves yet.
        internal = {
            f"{method.upper()} {path}"
            for path, method, operation in self.operations
            if operation.get("x-internal") and not path.startswith("/internal/gate/")
        }
        self.assertEqual(
            {
                "POST /compute/credits/crypto",
                "POST /compute/credits/x402",
                "POST /compute/paygo",
                "POST /v1/budget/topup",
                "POST /v1/enclaves/{id}/evidence",
                "POST /network/config/release",
                "POST /gkm/key-packages",
                "POST /gkm/key-packages/claim",
                "GET /gkm/groups/{group_id}/epochs",
                "POST /gkm/groups/{group_id}/epochs/{n}",
                "POST /gkm/groups/{group_id}/welcome/{n}",
                "HEAD /gkm/groups/{group_id}/welcome/{n}",
                "GET /gkm/groups/{group_id}/group-info",
                "POST /gkm/groups/{group_id}/group-info",
                "POST /gkm/groups/{group_id}/ack",
                "GET /gkm/welcomes",
            },
            internal,
        )
        for path, method, operation in self.operations:
            with self.subTest(path=path, method=method):
                if path.startswith("/internal/"):
                    self.assertTrue(operation["x-internal"])
                    self.assertEqual("Between services", operation["tags"][0])
                else:
                    self.assertNotEqual("Between services", operation["tags"][0])
                if operation.get("x-status") == "planned":
                    self.assertTrue(operation["x-internal"])

    def test_the_javascript_client_carries_public_operations_of_api_alone(self):
        marked = [(path, method, o) for path, method, o in self.operations if "x-js-client" in o]
        self.assertTrue(marked)
        for path, method, operation in marked:
            with self.subTest(path=path, method=method):
                self.assertIs(True, operation["x-js-client"])
                self.assertNotIn("x-internal", operation)
                self.assertNotIn("servers", self.spec["paths"][path])

    def test_only_a_public_route_takes_no_credential(self):
        # a route whose security says none, or may be none, is named here with
        # what it checks instead
        self.assertEqual(
            OPEN_ROUTES,
            {
                f"{method.upper()} {path}"
                for path, method, operation in self.operations
                if not operation.get("security", self.spec["security"])
                or {} in operation.get("security", self.spec["security"])
            },
        )

    def test_the_file_keeps_to_the_yaml_the_reference_reads(self):
        # ur.io's /docs/api reads the file with a small YAML reader of its own: no folded text and no
        # mapping written in braces but the empty one
        text = Path(__file__).with_name("sidecar.yml").read_text()
        for number, line in enumerate(text.split("\n"), 1):
            with self.subTest(line=number):
                self.assertNotRegex(line, r"^ *(?:- )?[\w$/\"{}.-]+: >[-+]?$")
                self.assertNotRegex(line, r"^ *(?:- )?[\w$/\".-]+: \{[^}]+\}$")


class RoutesTest(unittest.TestCase):
    """Each service's routes."""

    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()

    def test_compute_listing_distinguishes_public_prices_from_authenticated_choices(self):
        read = self.spec["paths"]["/compute/tiers"]["get"]
        self.assertEqual("computeTiers", read["operationId"])
        self.assertNotIn("x-internal", read)
        self.assertEqual([{}, {"BearerAuth": []}], read["security"])
        self.assertNotIn("requestBody", read)
        response = read["responses"]["200"]
        self.assertEqual({"Cache-Control", "Vary"}, set(response["headers"]))
        listing = response["content"]["application/json"]["schema"]["$ref"]
        self.assertEqual("#/components/schemas/ComputeTierListing", listing)
        schemas = self.spec["components"]["schemas"]
        tiers = schemas["ComputeTierListing"]
        self.assertEqual({"plans", "price_list"}, set(tiers["required"]))
        fields = tiers["properties"]
        self.assertEqual(
            {"plans", "price_list", "network_plan", "sales_open", "credit_open", "may_buy", "period", "paygo", "other_plan", "requests",
             "not_for_sale", "storage_stays", "buys_signed_in", "owner_sign_in"},
            set(fields),
        )
        self.assertEqual("boolean", fields["buys_signed_in"]["type"])
        self.assertEqual("boolean", fields["owner_sign_in"]["type"])
        other = fields["other_plan"]
        self.assertEqual({"tier", "market", "renewal", "end_ms"}, set(other["properties"]))
        self.assertEqual(set(other["properties"]), set(other["required"]))
        self.assertEqual(["on", "stopping", "off"], other["properties"]["renewal"]["enum"])
        self.assertEqual("#/components/schemas/ComputePaygoStatus", fields["paygo"]["$ref"])
        self.assertEqual((6, 6), (fields["plans"]["minItems"], fields["plans"]["maxItems"]))
        self.assertEqual(
            ["community", "network_pro", "mini", "pro", "ultra", "team"],
            schemas["ComputePlan"]["properties"]["plan"]["enum"],
        )
        prices = schemas["ComputePlanPrices"]
        self.assertNotIn("enclave_offers", prices["required"])
        self.assertIn("month_nano_usd", schemas["ComputePriceListEnclave"]["properties"])
        self.assertIn("reserve_nano_usd", schemas["ComputeVerifiedEnclaveOffer"]["required"])
        self.assertNotIn("reserve_nano_usd", schemas["ComputePriceListEnclave"]["properties"])

    def test_compute_plan_request_and_device_invoice_never_take_an_identity_or_payment(self):
        paths = self.spec["paths"]
        schemas = self.spec["components"]["schemas"]
        request = paths["/compute/request"]["post"]
        invoice = paths["/compute/credits/crypto"]["post"]
        self.assertEqual("computeRequest", request["operationId"])
        self.assertNotIn("x-internal", request)
        self.assertEqual("computeCreditsCrypto", invoice["operationId"])
        self.assertTrue(invoice["x-internal"])
        for operation, fields in [(request, {"action"}), (invoice, {"asset", "quantity"})]:
            self.assertEqual([{"BearerAuth": []}], operation["security"])
            self.assertTrue(operation["requestBody"]["required"])
            body = operation["requestBody"]["content"]["application/json"]["schema"]
            self.assertFalse(body["additionalProperties"])
            self.assertEqual(fields, set(body["required"]))
            self.assertEqual(fields, set(body["properties"]))
            self.assertNotIn("parameters", operation)
        self.assertEqual(["model", "enclave", "search", "storage"], schemas["ComputeRequestAction"]["enum"])
        self.assertEqual(["usdc_solana", "zec", "xmr", "tao", "btc", "eth", "sol"], schemas["ComputeInvoiceAsset"]["enum"])
        count = schemas["ComputeInvoiceStepCount"]
        self.assertEqual((1, 20), (count["minimum"], count["maximum"]))
        result = invoice["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
        self.assertEqual("#/components/schemas/ComputeDeviceInvoice", result)
        display = schemas["ComputeDeviceInvoice"]
        self.assertFalse(display["additionalProperties"])
        self.assertEqual(
            {"intent_id", "asset", "quantity", "network", "network_warning", "amount",
             "address", "memo", "uri", "expires_at"},
            set(display["properties"]),
        )
        self.assertEqual({"memo", "uri"}, set(display["properties"]) - set(display["required"]))

    def test_paygo_reads_usage_and_limits_setup_to_the_signed_in_web_page(self):
        paths = self.spec["paths"]
        self.assertNotIn("/compute/auto-renew", paths)
        read = paths["/compute/paygo"]["get"]
        change = paths["/compute/paygo"]["post"]
        self.assertEqual("computePaygo", read["operationId"])
        self.assertNotIn("requestBody", read)
        self.assertFalse(read.get("x-internal", False))
        self.assertEqual("computeSetPaygo", change["operationId"])
        self.assertTrue(change["x-internal"])
        for operation in (read, change):
            self.assertEqual([{"BearerAuth": []}], operation["security"])
            self.assertNotIn("x-status", operation)
            response = operation["responses"]["200"]["content"]["application/json"]["schema"]
            self.assertEqual("#/components/schemas/ComputePaygoStatus", response["allOf"][0]["$ref"])
            fields = response["allOf"][1]["properties"]
            if operation is read:
                self.assertEqual(
                    {"may_manage", "sales_open", "first_bill_at_max_nano_usd", "threshold_max_nano_usd", "buys_signed_in"},
                    set(fields),
                )
                self.assertNotIn("buys_signed_in", response["allOf"][1].get("required", []))
            else:
                self.assertEqual({"checkout_url"}, set(fields))
        status = self.spec["components"]["schemas"]["ComputePaygoStatus"]
        self.assertEqual(["on", "suspended", "off"], status["properties"]["state"]["enum"])
        self.assertEqual(
            {"state", "threshold_nano_usd", "block_nano_usd", "bill_at_nano_usd", "cap_nano_usd",
             "period_blocks_nano_usd", "first_paid", "setup_refused"},
            set(status["properties"]),
        )
        self.assertEqual(set(status["properties"]) - {"setup_refused"}, set(status["required"]))
        self.assertEqual(["changed", "card"], status["properties"]["setup_refused"]["enum"])
        self.assertNotIn("$ref", read["responses"]["403"])
        # a client JWT is refused in plain text, and the compute route's own refusals have a code
        refused = change["responses"]["403"]["content"]
        self.assertEqual({"application/json", "text/plain"}, set(refused))
        self.assertEqual("#/components/schemas/ComputeApiRefusal", refused["application/json"]["schema"]["$ref"])
        client = self.spec["components"]["responses"]["ClientJwtRefused"]["content"]["text/plain"]
        self.assertEqual(client, refused["text/plain"])
        self.assertIn("guest_sign_in_required", change["responses"]["403"]["description"])
        self.assertTrue(change["requestBody"]["required"])
        off, on = change["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
        for variant in (off, on):
            self.assertFalse(variant["additionalProperties"])
            self.assertEqual(["on"], variant["required"])
            self.assertIs(variant["properties"]["on"]["const"], variant is on)
        self.assertEqual({"on"}, set(off["properties"]))
        limits = {"threshold_nano_usd", "bill_at_nano_usd", "cap_nano_usd"}
        self.assertEqual({"on"} | limits, set(on["properties"]))
        for name in limits:
            self.assertEqual(1, on["properties"][name]["minimum"])

    def test_compute_checkout_separates_credits_from_tiers(self):
        checkout = self.spec["paths"]["/compute/checkout"]["post"]
        credits, tier = checkout["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
        for body, name in ((credits, "credits"), (tier, "tier")):
            self.assertEqual([name], body["required"])
            self.assertEqual({name}, set(body["properties"]))
            self.assertFalse(body["additionalProperties"])
        amount = credits["properties"]["credits"]
        self.assertEqual((5, 500, 5), (amount["minimum"], amount["maximum"], amount["multipleOf"]))
        self.assertEqual([1, 2, 3], tier["properties"]["tier"]["enum"])

    def test_mail_domain_changes_refuse_a_client_token(self):
        for path in ("/network/dns/connect", "/network/dns/dmarc-manage"):
            with self.subTest(path=path):
                change = self.spec["paths"][path]["post"]
                self.assertEqual([{"BearerAuth": []}], change["security"])
                self.assertEqual(
                    "#/components/responses/ClientJwtRefused",
                    change["responses"]["403"]["$ref"],
                )
                self.assertIn("503", change["responses"])

    def test_sidecar_routes_are_documented(self):
        # The Go route tests check each operation's implementation status.
        expected = {
            "/network/enroll": {"post"},
            "/network/config/projection": {"get", "post"},
            "/network/config/delta": {"post"},
            "/network/config/reseed": {"post"},
            "/acl/ack": {"post"},
            "/acl/invite": {"post"},
            "/acl/accept-invite": {"post"},
            "/evs/v1/repos/{repo_id}": {"put", "get", "delete"},
            "/evs/v1/repos/{repo_id}/restore": {"post"},
            "/evs/v1/repos/{repo_id}/activate": {"post"},
            "/evs/v1/repos/{repo_id}/activate/migration": {"get", "post", "put"},
            "/evs/v1/repos/{repo_id}/reseed": {"post"},
            "/evs/v1/repos/{repo_id}/migrate": {"post"},
            "/evs/v1/repos/{repo_id}/objects": {"get"},
            "/evs/v1/repos/{repo_id}/move": {"post"},
            "/evs/v1/repos/{repo_id}/move/migration": {"post"},
            "/evs/v1/repos/{repo_id}/segments/{segment_id}": {"put"},
            "/evs/v1/repos/{repo_id}/push": {"post"},
            "/evs/v1/repos/{repo_id}/push/{push_id}/{part}": {"post"},
            "/evs/v1/repos/{repo_id}/push/{push_id}/lease": {"post"},
            "/evs/v1/repos/{repo_id}/path-epoch": {"post"},
            "/evs/v1/repos/{repo_id}/path-epoch/block": {"post"},
            "/evs/v1/repos/{repo_id}/read": {"post"},
            "/evs/v1/repos/{repo_id}/refs": {"get"},
            "/evs/v1/repos/{repo_id}/log": {"get"},
            "/evs/v1/repos/{repo_id}/slots/delete": {"post"},
            "/evs/v1/repos/{repo_id}/drops/preview": {"post"},
            "/evs/v1/repos/{repo_id}/drops/preview/{preview_id}": {"get"},
            "/evs/v1/repos/{repo_id}/drops": {"get"},
            "/evs/v1/store/objects": {"get"},
            "/evs/v1/store/object/{key}": {"get"},
            "/evs/v1/subscriptions": {"post", "get", "delete"},
        }
        methods = {"get", "put", "post", "delete", "patch"}
        paths = self.spec["paths"]
        evs_hosts = set()
        for path, want in expected.items():
            with self.subTest(path=path):
                self.assertIn(path, paths)
                item = paths[path]
                self.assertEqual(want, methods & set(item))
                for method in want:
                    operation = item[method]
                    self.assertNotIn("x-internal", operation)
                if path.startswith("/evs/"):
                    evs_hosts.add(item["servers"][0]["url"])
                    for method in want:
                        self.assertEqual([{"ServiceTokenAuth": []}], item[method]["security"])
                else:
                    self.assertNotIn("servers", item)
        # evs is one host of its own, so no path falls back to api's
        self.assertEqual(1, len(evs_hosts))
        self.assertFalse(evs_hosts & {server["url"] for server in self.spec["servers"]})
        enroll = paths["/network/enroll"]["post"]
        self.assertEqual([], enroll["security"])
        args = self.spec["components"]["schemas"]["NetworkEnrollArgs"]
        self.assertNotIn("bundle", args["properties"])

    def test_tls_routes_are_documented_with_their_credentials(self):
        # The certificate routes of §13.15 and the delegated ACME operations
        # of DESIGN-DETAILS §17.2 share api's host.
        expected = {
            ("/tls/cert-order", "post"): ["ServiceTokenAuth"],
            ("/tls/cert-order/{cert_id}", "get"): ["ServiceTokenAuth"],
            ("/tls/cert-register", "post"): ["ServiceTokenAuth"],
            ("/tls/certs", "get"): ["BearerAuth", "ServiceTokenAuth"],
            ("/tls/cert-revoke", "post"): ["BearerAuth"],
            ("/tls/custom-claim", "post"): ["ServiceTokenAuth"],
            ("/tls/custom-progress", "post"): ["ServiceTokenAuth"],
            ("/tls/custom-account", "post"): ["ServiceTokenAuth"],
            ("/tls/custom-challenge", "post"): ["ServiceTokenAuth"],
            ("/tls/custom-challenge/{challenge_id}", "get"): ["ServiceTokenAuth"],
        }
        methods = {"get", "put", "post", "delete", "patch"}
        paths = self.spec["paths"]
        self.assertEqual(
            {path for path, _ in expected},
            {path for path in paths if path.startswith("/tls/")},
        )
        for (path, method), schemes in expected.items():
            with self.subTest(path=path, method=method):
                item = paths[path]
                self.assertEqual({method}, methods & set(item))
                self.assertNotIn("servers", item)
                operation = item[method]
                self.assertNotIn("x-internal", operation)
                self.assertEqual([{scheme: []} for scheme in schemes], operation["security"])
        # the bodies' fields are sidecar tls_api.go's JSON names, which its
        # TestTlsBodiesKeepTheirWireNames pins on that side
        schemas = self.spec["components"]["schemas"]
        fields = {
            "TlsCertOrderArgs": {"csr", "attestation", "replaces"},
            "TlsCertOrderResult": {"cert_id", "state", "retry_after_ms"},
            "TlsCertOrderStatus": {"state", "retry_after_ms", "chain", "ari_window_start", "ari_window_end"},
            "TlsCertsResult": {"certs", "queued_csrs", "accounts"},
            "TlsCertRegisterArgs": {"cert_id", "claim_seq", "chain", "account_uri", "ari_window_start", "ari_window_end"},
            "TlsCertRevokeArgs": {"cert_id", "key_compromise"},
            "TlsCertRecord": {
                "cert_id", "network_id", "client_id", "sidecar_id", "identifier_set_sha256",
                "spki_sha256", "attestation", "csr", "ca", "account_uri", "profile", "serial",
                "not_before", "not_after", "ari_window_start", "ari_window_end", "state",
                "state_time", "successor_cert_id", "chain", "revocation_reason",
                "custom_host", "custom_domain", "custom_reason", "wait_ms", "host_ready", "owner",
            },
        }
        for name, want in fields.items():
            with self.subTest(schema=name):
                self.assertEqual(want, set(schemas[name]["properties"]))
        self.assertEqual(
            [
                "queued", "ordering", "waiting_dns", "issued", "failed", "revoking", "revoked", "expired",
                "custom_queued", "custom_ordering", "custom_issued", "custom_revoking",
            ],
            schemas["TlsCertState"]["enum"],
        )

    def test_socket_routes_are_documented_with_their_credentials(self):
        # DESIGN.md §9.15's routes. The four protected routes take
        # a sockets service token, POST /socket/listeners, the listeners list
        # (§9.6; D-SOCK-21, D-SOCK-22), among them. GET /socket/keys is public.
        # sockets serves them on one host of its own, never api's, so
        # check-routes.sh leaves them out of api's.
        expected = {
            ("/socket/registrations", "post"): [{"ServiceTokenAuth": []}],
            ("/socket/find", "post"): [{"ServiceTokenAuth": []}],
            ("/socket/list", "get"): [{"ServiceTokenAuth": []}],
            ("/socket/listeners", "post"): [{"ServiceTokenAuth": []}],
            ("/socket/keys", "get"): [],
        }
        methods = {"get", "put", "post", "delete", "patch"}
        paths = self.spec["paths"]
        self.assertEqual(
            {path for path, _ in expected},
            {path for path in paths if path.startswith("/socket/")},
        )
        hosts = set()
        for (path, method), security in expected.items():
            with self.subTest(path=path, method=method):
                item = paths[path]
                self.assertEqual({method}, methods & set(item))
                hosts.add(item["servers"][0]["url"])
                operation = item[method]
                self.assertNotIn("x-internal", operation)
                self.assertEqual(security, operation["security"])
        # one host of its own, so no path falls back to api's
        self.assertEqual(1, len(hosts))
        self.assertFalse(hosts & {server["url"] for server in self.spec["servers"]})
        # the bodies' fields are sidecar socket_api.go's JSON names, which its
        # TestSocketRouteBodyNames pins on that side
        schemas = self.spec["components"]["schemas"]
        fields = {
            "SocketRegistrationsArgs": {"set_version", "key_start", "key_end", "registrations"},
            "SocketRegistration": {
                "name", "name_token", "sealed_name", "listen_id", "protocol", "version", "alpn",
                "app_mode", "weight", "max_streams", "exclusive", "affinity", "serving", "draining",
                "inflight", "claim",
                "certified_names", "acme_names", "store_genesis", "grant_expire_millis",
            },
            "SocketRegistrationsResult": {
                "statuses", "set_version", "server_time", "ticket_keys", "lease_ticket_keys",
                "urnetwork_edge", "streams_stopped", "error", "quota_refusals",
            },
            "SocketError": {"code", "retry_after_ms"},
            "SocketTicketKey": {"key_id", "public_key", "expire_time_millis"},
            "SocketFindArgs": {
                "name", "name_token", "network_id", "affinity_key", "failed_tickets", "client_ids",
                # what the metadata list's sock-2 (metadata_list.yml) names of a dial
                # beside those: DESIGN.md §9.6, "Find's request"
                "protocol", "min_version", "alpn", "server_name", "holder",
            },
            "SocketFailedTicket": {"ticket", "reason"},
            "SocketFindTicket": {"ticket", "claim"},
            "SocketFindResult": {"primary", "backup", "error"},
            "SocketListName": {"name", "name_token", "sealed_name"},
            "SocketListResult": {"names", "next_cursor", "error"},
            "SocketListenersArgs": {"name", "name_token", "cursor"},
            "SocketListenersEntry": {
                "listener_client_id", "sidecar_id", "listen_id", "protocol", "version", "alpn",
                "app_mode", "store_genesis", "serving", "draining", "claim",
            },
            "SocketListenersResult": {"listeners", "cursor", "error"},
            "SocketKeysResult": {"keys"},
        }
        for name, want in fields.items():
            with self.subTest(schema=name):
                self.assertEqual(want, set(schemas[name]["properties"]))
        enums = {
            "SocketRegistrationStatus": ["ok", "revoked", "denied", "taken", "invalid"],
            "SocketErrorCode": [
                "no_listener", "busy", "denied", "quota", "unavailable", "stale", "invalid",
            ],
            "SocketFailedReason": ["timeout", "refused"],
        }
        for name, want in enums.items():
            with self.subTest(schema=name):
                self.assertEqual(want, schemas[name]["enum"])

    def test_served_evs_routes_answer_in_evs_messages(self):
        # plan-EVS1-format-bytes #8: evs's bodies are evs.proto messages as
        # application/x-protobuf, but a segment's raw bytes, and every answer but
        # a 200 is an EvsRefusalReply (connect-m1-c11-route-scope #2: the task
        # that serves a route fixes its encoding as it lifts planned)
        paths = self.spec["paths"]
        refusal = {"$ref": "#/components/schemas/EvsRefusalReply"}
        evs_operations = (
            (path, method, operation)
            for path, item in paths.items()
            if path.startswith("/evs/")
            for method, operation in item.items()
            if method in {"get", "post", "put", "delete", "patch", "head"}
            and operation.get("x-status") != "planned"
        )
        for path, method, operation in evs_operations:
            with self.subTest(path=path, method=method):
                self.assertEqual([{"ServiceTokenAuth": []}], operation["security"])
                for status, response in operation["responses"].items():
                    if status.startswith("2"):
                        continue
                    self.assertEqual({"application/x-protobuf": {"schema": refusal}}, response["content"], status)
        create = paths["/evs/v1/repos/{repo_id}"]["put"]
        self.assertNotIn("requestBody", create)
        self.assertNotIn("content", create["responses"]["200"])
        upload = paths["/evs/v1/repos/{repo_id}/segments/{segment_id}"]["put"]
        self.assertEqual({"application/octet-stream"}, set(upload["requestBody"]["content"]))
        self.assertEqual(
            {"application/x-protobuf": {"schema": {"$ref": "#/components/schemas/EvsUploadReceipt"}}},
            upload["responses"]["200"]["content"],
        )
        schemas = self.spec["components"]["schemas"]
        for name in ("EvsRefusalReply", "EvsUploadReceipt"):
            self.assertEqual({"type": "string", "format": "binary"}, {key: schemas[name][key] for key in ("type", "format")})

    def test_evs_repo_objects_exposes_moved_destination(self):
        operation = self.spec["paths"]["/evs/v1/repos/{repo_id}/objects"]["get"]
        moved = operation["responses"]["409"]
        self.assertIn("`MOVED`", moved["description"])
        self.assertIn("`moved_to`", moved["description"])
        self.assertEqual(
            "#/components/schemas/EvsRefusalReply",
            moved["content"]["application/x-protobuf"]["schema"]["$ref"],
        )

    def test_migration_ref_inventory_pages_physical_heads(self):
        refs = self.spec["paths"]["/evs/v1/repos/{repo_id}/refs"]["get"]
        query = {p["name"]: p for p in refs["parameters"] if p.get("in") == "query"}
        self.assertIn("moved_after", query)
        self.assertEqual("^([0-9a-f]{32})?$", query["refs_after"]["schema"]["pattern"])
        self.assertEqual(
            {"type": "integer", "minimum": 1, "maximum": 128, "default": 128},
            query["limit"]["schema"],
        )
        page = refs["responses"]["200"]
        self.assertEqual("^([0-9a-f]{32}|end)$", page["headers"]["Evs-Refs-Next"]["schema"]["pattern"])
        self.assertEqual(
            "#/components/schemas/EvsRefsReply",
            page["content"]["application/x-protobuf"]["schema"]["$ref"],
        )

    def test_the_enclave_invite_names_one_start_of_one_enclave(self):
        invite = self.spec["paths"]["/sidecar/enclave-invite"]["post"]
        self.assertNotIn("x-internal", invite)
        self.assertEqual([{"BearerAuth": []}], invite["security"])
        proof, = invite["parameters"]
        self.assertEqual(("DPoP", "header", True), (proof["name"], proof["in"], proof["required"]))
        self.assertEqual("#/components/responses/SidecarProofRefused", invite["responses"]["403"]["$ref"])
        args = self.spec["components"]["schemas"]["SidecarEnclaveInviteArgs"]
        self.assertFalse(args["additionalProperties"])
        self.assertEqual({"duration_seconds", "enclave_id", "incarnation"}, set(args["properties"]))
        self.assertEqual(set(args["properties"]), set(args["required"]))
        seconds = args["properties"]["duration_seconds"]
        self.assertEqual((300, 900), (seconds["minimum"], seconds["maximum"]))
        self.assertEqual(1, args["properties"]["incarnation"]["minimum"])

    def test_cloud_invite_only_takes_lifetime(self):
        invite = self.spec["paths"]["/sidecar/cloud-invite"]["post"]
        self.assertNotIn("x-internal", invite)
        self.assertEqual([{"BearerAuth": []}], invite["security"])
        proof, = invite["parameters"]
        self.assertEqual(("DPoP", "header", True), (
            proof["name"], proof["in"], proof["required"],
        ))
        self.assertNotIn("x-request-option", proof)
        self.assertEqual(
            "#/components/responses/SidecarProofRefused",
            invite["responses"]["403"]["$ref"],
        )
        schemas = self.spec["components"]["schemas"]
        args = schemas["SidecarCloudInviteArgs"]
        self.assertFalse(args["additionalProperties"])
        self.assertEqual(["duration_seconds"], args["required"])
        self.assertEqual({"duration_seconds"}, set(args["properties"]))
        seconds = args["properties"]["duration_seconds"]
        self.assertEqual((300, 900), (seconds["minimum"], seconds["maximum"]))
        result = schemas["SidecarCloudInviteResult"]
        self.assertFalse(result["additionalProperties"])
        self.assertEqual(["auth_key"], result["required"])
        self.assertEqual({"auth_key"}, set(result["properties"]))

    def test_auth_key_routes_are_served(self):
        # TEAM-M1-03 serves §7.8's auth key routes: out of the planned list,
        # the network credential's (403 for a client token), and the bundle never
        # a field of any of them
        paths = self.spec["paths"]
        schemas = self.spec["components"]["schemas"]
        for path, methods in {"/network/auth-keys": {"get", "post"}, "/network/auth-key-revoke": {"post"}}.items():
            for method in methods:
                with self.subTest(path=path, method=method):
                    operation = paths[path][method]
                    self.assertNotIn("x-status", operation)
                    self.assertNotIn("x-internal", operation)
                    self.assertEqual([{"BearerAuth": []}], operation["security"])
                    self.assertEqual("#/components/responses/ClientJwtRefused", operation["responses"]["403"]["$ref"])
        self.assertEqual({"bundle_still_admits", "note", "error"}, set(schemas["NetworkAuthKeyRevokeResult"]["properties"]))
        for name in ("NetworkAuthKey", "NetworkAuthKeyCreateArgs", "NetworkAuthKeyCreateResult", "NetworkAuthKeyRevokeResult"):
            self.assertNotIn("bundle", schemas[name]["properties"])

    def test_compute_reserve_reads_and_explicit_choices(self):
        path = self.spec["paths"]["/compute/reserve"]
        self.assertEqual({"get", "post"}, set(path))
        read, change = path["get"], path["post"]
        for operation, name, answer in ((read, "computeReserve", "ComputeReserveListAnswer"),
                                        (change, "computeSetReserve", "ComputeReserveChangeAnswer")):
            self.assertEqual(name, operation["operationId"])
            self.assertNotIn("x-internal", operation)
            self.assertNotIn("x-status", operation)
            self.assertEqual([{"BearerAuth": []}], operation["security"])
            replies = operation["responses"]
            self.assertEqual("#/components/schemas/" + answer,
                             replies["200"]["content"]["application/json"]["schema"]["$ref"])
            self.assertIn("credential_refused", replies["403"]["description"])
            self.assertLessEqual({"400", "401", "403", "500", "503"}, set(replies))
        self.assertNotIn("requestBody", read)
        filter_by, = read["parameters"]
        self.assertEqual(("query", "enclave_id", False, "uuid"),
                         (filter_by["in"], filter_by["name"], filter_by["required"], filter_by["schema"]["format"]))
        self.assertIn("network's credential", read["description"])
        self.assertNotIn("parameters", change)
        body = change["requestBody"]
        self.assertTrue(body["required"])
        self.assertEqual("#/components/schemas/ComputeReserveChange",
                         body["content"]["application/json"]["schema"]["$ref"])
        for term in ("untagged member device", "exact sponsor device", "indexer enclave", "Owner or Admin",
                     "Delegation", "kind 19", "unfunded"):
            self.assertIn(term, change["description"])
        for status, code in (("403", "role_required"), ("404", "enclave_unknown"), ("409", "enclave_stopped")):
            self.assertIn(code, change["responses"][status]["description"])
        schemas = self.spec["components"]["schemas"]
        args = schemas["ComputeReserveChange"]
        self.assertFalse(args["additionalProperties"])
        self.assertEqual(["enclave_id", "on"], args["required"])
        self.assertEqual({"enclave_id", "on"}, set(args["properties"]))
        self.assertEqual("boolean", args["properties"]["on"]["type"])
        self.assertEqual("00000000-0000-0000-0000-000000000000", args["properties"]["enclave_id"]["not"]["const"])
        reserve = {"$ref": "#/components/schemas/ComputeReserveBody"}
        self.assertEqual(reserve, schemas["ComputeReserveListAnswer"]["properties"]["reserves"]["items"])
        row = schemas["ComputeReserveBody"]
        self.assertEqual({"end_time_ms"}, set(row["properties"]) - set(row["required"]))
        self.assertEqual(["person", "tier_renewal", "balance_renewal"], row["properties"]["source"]["enum"])
        answer = schemas["ComputeReserveChangeAnswer"]
        self.assertEqual({"reserve", "returned_nano_usd", "unfunded", "need_nano_usd", "available_nano_usd"},
                         set(answer["required"]))
        self.assertEqual([reserve, {"type": "null"}], answer["properties"]["reserve"]["oneOf"])

    def test_compute_broker_counts_a_topup_without_the_payment(self):
        path = self.spec["paths"]["/v1/budget/topup"]
        self.assertEqual([{"url": "https://compute.bringyour.com"}], path["servers"])
        operation = path["post"]
        self.assertTrue(operation["x-internal"])
        self.assertNotIn("x-status", operation)
        self.assertEqual("computeBudgetTopup", operation["operationId"])
        self.assertEqual([{"ServiceTokenAuth": []}], operation["security"])
        key, = operation["parameters"]
        self.assertEqual(("header", "Idempotency-Key", True, "uuid"),
                         (key["in"], key["name"], key["required"], key["schema"]["format"]))
        for term in ("google.protobuf.Struct", "agent_id", "quantity", "payment-derived ID only",
                     "without counting twice", "voided entry", "/compute/credits/x402"):
            self.assertIn(term, operation["description"])
        self.assertTrue(operation["requestBody"]["required"])
        replies = operation["responses"]
        self.assertIn("google.protobuf.StringValue", replies["200"]["description"])
        for message in (operation["requestBody"], replies["200"]):
            self.assertEqual({"application/x-protobuf": {"schema": {"type": "string", "format": "binary"}}},
                             message["content"])
        for status, refusal in (("400", "ComputeInvalid"), ("401", "ComputeUnauthenticated"),
                                ("402", "ComputeInsufficientQuota"), ("403", "ComputeScope"),
                                ("429", "ComputeHeld"), ("503", "ComputeUnavailable")):
            self.assertEqual("#/components/responses/" + refusal, replies[status]["$ref"])

    def test_compute_device_payment_uses_only_the_broker_entry(self):
        operation = self.spec["paths"]["/compute/credits/x402"]["post"]
        self.assertTrue(operation["x-internal"])
        self.assertNotIn("x-status", operation)
        self.assertEqual([{"BearerAuth": []}], operation["security"])
        self.assertEqual("computeCreditsX402", operation["operationId"])
        payment, = operation["parameters"]
        self.assertEqual(("header", "PAYMENT-SIGNATURE", False),
                         (payment["in"], payment["name"], payment["required"]))
        body = operation["requestBody"]
        self.assertTrue(body["required"])
        self.assertEqual({"$ref": "#/components/schemas/ComputeDeviceCreditsArgs"},
                         body["content"]["application/json"]["schema"])
        args = self.spec["components"]["schemas"]["ComputeDeviceCreditsArgs"]
        self.assertFalse(args["additionalProperties"])
        self.assertEqual(["sku_id", "quantity"], args["required"])
        self.assertEqual({"sku_id", "quantity"}, set(args["properties"]))
        self.assertEqual(["compute_credits"], args["properties"]["sku_id"]["enum"])
        quantity = args["properties"]["quantity"]
        self.assertEqual(("integer", 1, 20), (quantity["type"], quantity["minimum"], quantity["maximum"]))
        for term in ("strict_exp", "/x402/purchase", "one-use broker approval", "before settlement"):
            self.assertIn(term, operation["description"])
        replies = operation["responses"]
        self.assertIn("PAYMENT-REQUIRED", replies["402"]["headers"])
        self.assertIn("PAYMENT-RESPONSE", replies["200"]["headers"])
        self.assertIn("text/plain", replies["403"]["content"])
        self.assertEqual({"application/json", "text/plain"}, set(replies["503"]["content"]))
        self.assertEqual({"200", "400", "401", "402", "403", "404", "409", "500", "502", "503"}, set(replies))

    def test_a_device_names_how_many_credit_steps_it_buys(self):
        # /x402/purchase, where the count may be left out, is bringyour.yml's
        device = self.spec["components"]["schemas"]["ComputeDeviceCreditsArgs"]
        self.assertIn("quantity", device["required"])
        self.assertEqual(1, device["properties"]["quantity"]["minimum"])


class GkmRoutesTest(unittest.TestCase):
    """The routes of DESIGN.md §10.14."""

    methods = METHODS
    expected = {
        "/gkm/key-packages": {"post"},
        "/gkm/key-packages/claim": {"post"},
        "/gkm/reader-key": {"post"},
        "/gkm/reader-key/{sidecar_id}": {"get"},
        "/gkm/reader-keys": {"post"},
        "/gkm/groups": {"post"},
        "/gkm/groups/{group_id}": {"get"},
        "/gkm/repos/{repo_id}/forms": {"get", "post"},
        "/gkm/repos/{repo_id}/forms/latest": {"get"},
        "/gkm/repos/{repo_id}/drop-key": {"get"},
        "/gkm/repos/{repo_id}/holder": {"get"},
        "/gkm/repos/{repo_id}/migrate": {"get", "post"},
        "/gkm/groups/{group_id}/epochs": {"get"},
        "/gkm/groups/{group_id}/epochs/{n}": {"post"},
        "/gkm/groups/{group_id}/gen": {"get"},
        "/gkm/groups/{group_id}/gen/{g}": {"post"},
        "/gkm/groups/{group_id}/wraps/{g}": {"get"},
        "/gkm/groups/{group_id}/wraps/{g}/{c8}": {"post"},
        "/gkm/groups/{group_id}/recovery-wraps/{g}/{c8}": {"post"},
        "/gkm/groups/{group_id}/ladder": {"post"},
        "/gkm/groups/{group_id}/welcome/{n}": {"post", "head"},
        "/gkm/groups/{group_id}/group-info": {"get", "post"},
        "/gkm/groups/{group_id}/ack": {"post"},
        "/gkm/welcomes": {"get"},
        "/gkm/recovery/{member_id}/wraps": {"get", "post", "delete"},
        "/gkm/delegation-keys": {"post"},
        "/gkm/delegation-keys/{delegation_id}": {"get", "put"},
    }

    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()

    def operations(self):
        """gkm's operations, as (method, path)."""
        return [(method, path) for path, method, _ in operations(self.spec) if path.startswith("/gkm/")]

    def test_every_route_is_documented_on_gkms_own_host(self):
        paths = {path: item for path, item in self.spec["paths"].items() if path.startswith("/gkm/")}
        self.assertEqual(set(self.expected), set(paths))
        api_host = urlparse(self.spec["servers"][0]["url"]).hostname
        gkm_host = "gkm." + api_host.split(".", 1)[1]
        for path, want in self.expected.items():
            with self.subTest(path=path):
                item = paths[path]
                self.assertEqual(want, self.methods & set(item))
                self.assertEqual(gkm_host, urlparse(item["servers"][0]["url"]).hostname)
                for method in want:
                    operation = item[method]
                    self.assertEqual("x-status" in operation, "x-internal" in operation)
                    self.assertEqual([{"ServiceTokenAuth": []}], operation["security"])

    def test_every_body_is_binary(self):
        # the messages of sidecar's protocol/gkm.proto, which a schema here would restate
        for method, path in self.operations():
            operation = self.spec["paths"][path][method]
            with self.subTest(path=path, method=method):
                bodies = [operation.get("requestBody", {}), *operation["responses"].values()]
                for body in bodies:
                    self.assertLessEqual(set(body.get("content", {})), {"application/octet-stream"})

    def description(self, method, path):
        """An operation's description on one line."""
        return " ".join(self.spec["paths"][path][method]["description"].split())

    def test_only_drop_key_takes_a_deposit_only_token(self):
        # QD-177: a token whose only repo scopes are deposit reaches GET drop-key
        # and nothing else at gkm, so every other route asks for r, rw or admin
        for method, path in self.operations():
            description = self.description(method, path)
            with self.subTest(path=path, method=method):
                if (method, path) == ("get", "/gkm/repos/{repo_id}/drop-key"):
                    self.assertIn("`deposit`", description)
                else:
                    self.assertNotIn("`deposit`", description)
                    self.assertRegex(description, r"`(r|rw|admin)`")

    def test_ordinary_and_frozen_group_form_reads(self):
        paths = self.spec["paths"]
        ordinary = paths["/gkm/repos/{repo_id}/forms"]["get"]
        query = {p["name"]: p for p in ordinary["parameters"] if p["in"] == "query"}
        self.assertFalse(query["latest"]["required"])
        self.assertEqual({"type": "string", "const": "1"}, query["latest"]["schema"])
        self.assertIn("400", ordinary["responses"])
        self.assertIn("GkmFormsReply", ordinary["description"])
        frozen = paths["/gkm/repos/{repo_id}/forms/latest"]["get"]
        self.assertIn("404", frozen["responses"])
        self.assertIn("unfinished re-form", frozen["responses"]["503"]["description"])
        self.assertIn("signed GroupForm", frozen["responses"]["200"]["description"])

    def test_a_reform_files_its_epoch_zero_with_its_form(self):
        # 10.6's checks: a re-form writes the GroupForm, epoch 0, ladder and first
        # wraps. Only the forms route can carry that epoch 0: POST /gkm/groups is
        # creation's, and an epoch POST needs the epoch before it
        description = self.description("post", "/gkm/repos/{repo_id}/forms")
        self.assertTrue(description.startswith("A `GkmGroupReformRequest`"), description)
        self.assertIn("epoch 0", description)

    def test_a_deleted_reseed_takes_the_form_and_the_ladder(self):
        # 10.8: a repo re-seeded as deleted takes only its GroupForm, with its
        # epoch 0 and ladder. QD-074 opens the ladder to every re-form, a stalled
        # group's and an IANA renumbering's too, and to that one in re-seed mode
        taking = {
            (method, path)
            for method, path in self.operations()
            if "re-seeded as deleted" in self.description(method, path)
        }
        self.assertEqual(
            {("post", "/gkm/repos/{repo_id}/forms"), ("post", "/gkm/groups/{group_id}/ladder")}, taking
        )
        self.assertIn("Open to every re-form", self.description("post", "/gkm/groups/{group_id}/ladder"))

    def test_a_recovery_wraps_412_names_its_unsigned_winner(self):
        # QD-468: a RecoveryWrap is unsigned, bare enc || ct, so the winner its
        # 412 carries cannot be the wraps route's Signed delivery
        responses = self.spec["paths"]["/gkm/groups/{group_id}/recovery-wraps/{g}/{c8}"]["post"]["responses"]
        self.assertIn("bare ciphertext", responses["200"]["description"])

    def test_statuses_are_the_designs(self):
        # a wrap's own 201, 412 and 409 ride its batch's 200, a claim in a
        # group a re-form closed answers 409 (QD-1186), and gkm answers 503
        # with Retry-After when it cannot answer now (§19.11)
        for path, want in {
            "/gkm/groups/{group_id}/epochs/{n}": {"200", "403", "409", "429", "503"},
            "/gkm/groups/{group_id}/gen/{g}": {"201", "403", "409", "412", "429", "503"},
            "/gkm/groups/{group_id}/wraps/{g}/{c8}": {"200", "403", "429", "503"},
            "/gkm/groups/{group_id}/recovery-wraps/{g}/{c8}": {"200", "400", "403", "429", "503"},
        }.items():
            with self.subTest(path=path):
                self.assertEqual(want, set(self.spec["paths"][path]["post"]["responses"]))

    def test_a_conflict_carries_the_winner(self):
        for path, status in (
            ("/gkm/groups/{group_id}/epochs/{n}", "409"),
            ("/gkm/groups/{group_id}/gen/{g}", "412"),
        ):
            with self.subTest(path=path):
                response = self.spec["paths"][path]["post"]["responses"][status]
                self.assertIn("application/octet-stream", response["content"])

    def test_a_closed_group_answers_with_its_closing_marker(self):
        # QD-1186: once a re-form's closing marker stands in the group it
        # re-forms, a claim or a commit there answers 409 with the marker, the
        # re-form's GroupForm, as another re-form does, and each delivery or
        # recovery wrap that stands answers 409 in its batch's 200. QD-1187: a
        # re-form whose group a claim moved past answers 409 with that
        # generation's GenRotate
        def response(path, status):
            response = self.spec["paths"][path]["post"]["responses"][status]
            return response, " ".join(response["description"].split())

        for path in (
            "/gkm/groups/{group_id}/gen/{g}",
            "/gkm/groups/{group_id}/epochs/{n}",
            "/gkm/repos/{repo_id}/forms",
        ):
            with self.subTest(path=path):
                conflict, description = response(path, "409")
                self.assertIn("application/octet-stream", conflict["content"])
                self.assertIn("`Signed` `GroupForm`", description)
        _, description = response("/gkm/repos/{repo_id}/forms", "409")
        self.assertIn("`Signed` `GenRotate` of the generation past the form's", description)
        for path in (
            "/gkm/groups/{group_id}/wraps/{g}/{c8}",
            "/gkm/groups/{group_id}/recovery-wraps/{g}/{c8}",
        ):
            with self.subTest(path=path):
                _, description = response(path, "200")
                self.assertIn("a re-form closed", description)
                self.assertIn("409 with no winner", description)

    def unavailable(self, method, path):
        """An operation's 503 and its description on one line."""
        response = self.spec["paths"][path][method]["responses"]["503"]
        return response, " ".join(response["description"].split())

    def test_every_route_answers_503_with_retry_after(self):
        # gkmservice's guard answers 503 on every route when the gate is closed,
        # gkm drains, or a token, state or store cannot be told, with no body
        # and Retry-After: the gate's reread interval while it is closed, else
        # UnavailableRetryAfter
        retry_after = {"Retry-After": {"$ref": "#/components/headers/GkmRetryAfter"}}
        for method, path in self.operations():
            with self.subTest(path=path, method=method):
                response, description = self.unavailable(method, path)
                self.assertNotIn("content", response)
                self.assertEqual(retry_after, response["headers"])
                self.assertTrue(description.startswith("gkm cannot answer"), description)
                self.assertIn("its gate is closed to the token's network", description)
                self.assertIn("No body.", description)
        header = self.spec["components"]["headers"]["GkmRetryAfter"]
        self.assertTrue(header["required"])
        self.assertEqual({"type": "integer", "minimum": 1}, header["schema"])
        description = " ".join(header["description"].split())
        self.assertIn("60, the interval at which gkm reads its gate again", description)
        self.assertIn("else 1", description)

    def test_a_routes_503_names_what_its_handler_adds(self):
        # the gate also closes to writes, which are every route but a GET, a HEAD
        # and the two batched reads (gkmservice's routes.go); a batch that cannot
        # be judged is refused whole before any of it is written, while a budget
        # refusal answers its items; HEAD welcome never turns a store fault into
        # the 404 that removes a joiner; and a statement's auth pin the state has
        # not reached yet waits rather than being refused
        batched_reads = {("post", "/gkm/reader-keys"), ("post", "/gkm/delegation-keys")}
        for method, path in self.operations():
            with self.subTest(path=path, method=method):
                _, description = self.unavailable(method, path)
                write = method not in ("get", "head") and (method, path) not in batched_reads
                self.assertEqual(write, "or to writes" in description)
        for path in (
            "/gkm/groups/{group_id}/wraps/{g}/{c8}",
            "/gkm/groups/{group_id}/recovery-wraps/{g}/{c8}",
        ):
            with self.subTest(path=path):
                _, description = self.unavailable("post", path)
                self.assertIn("cannot answer the batch now, and writes none of it", description)
                self.assertIn("0 or 429 instead", description)
                self.assertNotIn("the write budget cannot admit the write", description)
        _, description = self.unavailable("head", "/gkm/groups/{group_id}/welcome/{n}")
        self.assertIn("never a 404", description)
        for path in (
            "/gkm/groups",
            "/gkm/repos/{repo_id}/forms",
            "/gkm/groups/{group_id}/epochs/{n}",
            "/gkm/groups/{group_id}/gen/{g}",
        ):
            with self.subTest(path=path):
                _, description = self.unavailable("post", path)
                self.assertIn("auth pin", description)
                self.assertIn("the state has not reached yet", description)

    def test_a_resent_reform_whose_closing_was_taken_over_answers_503(self):
        # QD-1188: another re-form voids a closing stalled 10 minutes, then takes
        # the marker; the stalled form, resent in between, finds its closing
        # void, no generation past its form and no marker yet, and answers 503,
        # so a later resend finds the 409 with the marker that took over
        _, description = self.unavailable("post", "/gkm/repos/{repo_id}/forms")
        self.assertIn("voided its closing as stalled but before that one took the marker", description)
        self.assertIn("a later resend finds the 409 with the marker that took over", description)
        self.assertIn("under each of the 4 times gkm writes it", description)


if __name__ == "__main__":
    unittest.main()
