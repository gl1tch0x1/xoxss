"""Phase 7: optional backends, WSDL enumeration and interface hardening.

These tests pin the modernization follow-ups:

- ``xoxss.compat`` provides capability-gated orjson/lxml/selectolax and
  stdlib fallbacks that behave identically for the supported surface.
- ``--soap`` enumerates WSDL operations (document/literal + RPC) and sends
  a well-formed envelope with the declared SOAPAction.
- the REST surface validates requests and bounds retained jobs.
- ``--openapi`` (discovery) and ``--openapi-file`` (ingestion) coexist.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, List

import pytest

from xoxss import compat
from xoxss.core.config import ScanConfig
from xoxss.detection.dom_static import extract_scripts
from xoxss.ingestion.wsdl import (
    build_operation_envelope,
    load_wsdl_file,
    parse_wsdl,
)
from xoxss.interfaces.api_server import MAX_TRACKED_JOBS, JobStore
from xoxss.interfaces.validation import validate_scan_request
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


WSDL_DOCUMENT = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema"
  xmlns:tns="http://tempuri.org/" targetNamespace="http://tempuri.org/">
  <types><xsd:schema targetNamespace="http://tempuri.org/">
    <xsd:element name="GetUser"><xsd:complexType><xsd:sequence>
      <xsd:element name="id" type="xsd:string"/>
      <xsd:element name="name" type="xsd:string"/>
    </xsd:sequence></xsd:complexType></xsd:element>
    <xsd:element name="ListUsers"><xsd:complexType><xsd:sequence>
      <xsd:element name="filter" type="xsd:string"/>
    </xsd:sequence></xsd:complexType></xsd:element>
  </xsd:schema></types>
  <message name="GetUserSoapIn"><part name="parameters" element="tns:GetUser"/></message>
  <message name="ListUsersSoapIn"><part name="parameters" element="tns:ListUsers"/></message>
  <portType name="UserSoap">
    <operation name="GetUser"><input message="tns:GetUserSoapIn"/></operation>
    <operation name="ListUsers"><input message="tns:ListUsersSoapIn"/></operation>
  </portType>
  <binding name="UserSoap" type="tns:UserSoap">
    <soap:binding transport="http://schemas.xmlsoap.org/soap/http" style="document"/>
    <operation name="GetUser">
      <soap:operation soapAction="http://tempuri.org/GetUser" style="document"/>
    </operation>
    <operation name="ListUsers">
      <soap:operation soapAction="http://tempuri.org/ListUsers" style="document"/>
    </operation>
  </binding>
  <service name="User"><port name="UserSoap" binding="tns:UserSoap">
    <soap:address location="https://target.test/service.asmx"/>
  </port></service>
</definitions>"""


def test_compat_json_and_xml_roundtrip() -> None:
    payload = {"alpha": 1, "beta": ["a", "b"], "unicode": "café"}
    encoded = compat.json_dumps(payload)
    assert compat.json_loads(encoded) == payload
    assert compat.json_dumps(payload, indent=2).startswith("{")

    root = compat.xml_fromstring("<root><child>value</child></root>")
    assert compat.xml_localname(root[0].tag) == "child"
    assert "<child>value</child>" in compat.xml_tostring(root)
    with pytest.raises(ValueError):
        compat.xml_fromstring('<!DOCTYPE x [<!ENTITY e "boom">]><root/>')
    with pytest.raises(ValueError):
        compat.xml_fromstring("<root/>", max_bytes=1)


def test_wsdl_document_literal_operations() -> None:
    operations = parse_wsdl(WSDL_DOCUMENT)
    assert [operation.name for operation in operations] == ["GetUser", "ListUsers"]
    get_user = operations[0]
    assert get_user.endpoint == "https://target.test/service.asmx"
    assert get_user.soap_action == "http://tempuri.org/GetUser"
    assert get_user.input_element == "GetUser"
    assert get_user.input_parts == ("id", "name")
    assert get_user.style == "document"
    assert get_user.request_headers()["SOAPAction"] == '"http://tempuri.org/GetUser"'

    envelope = build_operation_envelope(get_user, "<script>alert(1)</script>")
    assert "GetUser" in envelope
    assert "&lt;script&gt;" in envelope
    assert "<tns:id>" in envelope


def test_wsdl_named_complex_type_parts_are_resolved() -> None:
    document = WSDL_DOCUMENT.replace(
        '<xsd:element name="GetUser"><xsd:complexType><xsd:sequence>\n'
        '      <xsd:element name="id" type="xsd:string"/>\n'
        '      <xsd:element name="name" type="xsd:string"/>\n'
        "    </xsd:sequence></xsd:complexType></xsd:element>",
        '<xsd:element name="GetUser" type="tns:GetUserType"/>\n'
        '    <xsd:complexType name="GetUserType"><xsd:sequence>\n'
        '      <xsd:element name="id" type="xsd:string"/>\n'
        '      <xsd:element name="name" type="xsd:string"/>\n'
        "    </xsd:sequence></xsd:complexType>",
    )
    get_user = parse_wsdl(document)[0]
    assert get_user.input_parts == ("id", "name")


def test_wsdl_http_bindings_are_not_enumerated() -> None:
    document = (
        WSDL_DOCUMENT.replace(
            'xmlns:tns="http://tempuri.org/"',
            'xmlns:tns="http://tempuri.org/" '
            'xmlns:http="http://schemas.xmlsoap.org/wsdl/http/"',
        )
        .replace(
            '<binding name="UserSoap"',
            '<binding name="UserHttpGet" type="tns:UserSoap">'
            '<http:binding verb="GET"/>'
            '<operation name="GetUser"><http:operation location="/GetUser"/>'
            "</operation></binding>\n  <binding name=\"UserSoap\"",
        )
        .replace(
            '<service name="User"><port name="UserSoap"',
            '<service name="User"><port name="UserHttpGet" binding="tns:UserHttpGet">'
            '<http:address location="https://target.test/GetUser"/></port>'
            '<port name="UserSoap"',
        )
    )
    operations = parse_wsdl(document)
    assert operations
    assert all(
        operation.endpoint == "https://target.test/service.asmx"
        for operation in operations
    )


def test_wsdl_per_operation_style_override() -> None:
    document = WSDL_DOCUMENT.replace(
        '<operation name="GetUser">\n      <soap:operation',
        '<operation name="GetUser" style="rpc">\n      <soap:operation',
    )
    operations = {operation.name: operation for operation in parse_wsdl(document)}
    assert operations["GetUser"].style == "rpc"
    assert operations["ListUsers"].style == "document"


def test_wsdl_soap12_action_is_placed_in_content_type() -> None:
    document = WSDL_DOCUMENT.replace(
        "http://schemas.xmlsoap.org/wsdl/soap/", "http://schemas.xmlsoap.org/wsdl/soap12/"
    )
    operation = parse_wsdl(document)[0]
    assert operation.soap_version == "1.2"
    headers = operation.request_headers()
    assert "SOAPAction" not in headers
    assert 'action="http://tempuri.org/GetUser"' in headers["Content-Type"]


def test_wsdl_missing_service_uses_default_endpoint() -> None:
    fragment = WSDL_DOCUMENT.split("<service")[0] + "</definitions>"
    operations = parse_wsdl(fragment, default_endpoint="https://fallback.test/svc")
    assert operations
    assert all(operation.endpoint == "https://fallback.test/svc" for operation in operations)


def test_wsdl_rpc_style_is_detected() -> None:
    rpc = WSDL_DOCUMENT.replace('style="document"', 'style="rpc"').replace(
        '<part name="parameters" element="tns:GetUser"/>',
        '<part name="id" type="xsd:string"/>',
    )
    operations = parse_wsdl(rpc)
    assert operations and all(operation.style == "rpc" for operation in operations)
    get_user = operations[0]
    # RPC wraps parts in an element named after the operation.
    assert get_user.input_element == "GetUser"
    assert "id" in get_user.input_parts


def test_wsdl_envelope_rejects_markup_in_element_names() -> None:
    from xoxss.ingestion.wsdl import SoapOperation

    hostile = SoapOperation(
        name="GetUser",
        endpoint="https://target.test/service.asmx",
        input_element="GetUser><injected",
        input_parts=("id",),
    )
    with pytest.raises(ValueError):
        build_operation_envelope(hostile, "x")

    hostile_part = SoapOperation(
        name="GetUser",
        endpoint="https://target.test/service.asmx",
        input_element="GetUser",
        input_parts=('id"><svg onload=alert(1)>',),
    )
    with pytest.raises(ValueError):
        build_operation_envelope(hostile_part, "x")


def test_wsdl_headers_strip_quote_and_crlf_injection() -> None:
    from xoxss.ingestion.wsdl import SoapOperation

    operation = SoapOperation(
        name="GetUser",
        endpoint="https://target.test/service.asmx",
        soap_action='http://x/GetUser"\r\nInjected: 1',
    )
    headers = operation.request_headers()
    assert "\r" not in headers["SOAPAction"]
    assert "\n" not in headers["SOAPAction"]
    assert headers["SOAPAction"] == '"http://x/GetUserInjected: 1"'


def test_wsdl_file_loading(tmp_path: Path) -> None:
    path = tmp_path / "service.wsdl"
    path.write_text(WSDL_DOCUMENT, encoding="utf-8")
    operations = load_wsdl_file(path)
    assert [operation.name for operation in operations] == ["GetUser", "ListUsers"]


def test_wsdl_rejects_oversized_document() -> None:
    from xoxss.ingestion.wsdl import MAX_WSDL_BYTES

    with pytest.raises(ValueError):
        parse_wsdl("<definitions>" + " " * MAX_WSDL_BYTES)


def _scanner(tmp_path: Path, **overrides: Any) -> XSSScanner:
    config_kwargs: Dict[str, Any] = dict(
        no_browser=True,
        no_resume=True,
        remote_payloads=False,
        payload_catalog=False,
        lazy_payloads=False,
        discover=False,
        crawl=False,
        dom=False,
        ast_analysis=False,
        check_libs=False,
        threads=1,
        concurrency=2,
        max_payloads=4,
        timeout=3,
        retries=0,
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
    )
    config_kwargs.update(overrides)
    config = ScanConfig(target="https://target.test/", **config_kwargs)
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


class _SoapResponse:
    def __init__(self, text: str) -> None:
        self.text = text
        self.error = None
        self.status = 200

    def header(self, name: str, default: str = "") -> str:
        return "text/xml" if name.lower() == "content-type" else default


class _WsdlSoapHttp:
    def __init__(self) -> None:
        self.posts: List[tuple] = []

    async def get(self, url: str, **kwargs: Any) -> _SoapResponse:
        return _SoapResponse("<soap:Envelope><soap:Body/></soap:Envelope>")

    async def post(self, url: str, **kwargs: Any) -> _SoapResponse:
        self.posts.append((url, kwargs))
        data = str(kwargs.get("data") or "")
        return _SoapResponse(
            f"<soap:Envelope><soap:Body><result>{data}</result></soap:Body></soap:Envelope>"
        )


def test_soap_probe_enumerates_wsdl_operations(tmp_path: Path) -> None:
    wsdl_path = tmp_path / "service.wsdl"
    wsdl_path.write_text(WSDL_DOCUMENT, encoding="utf-8")
    scanner = _scanner(tmp_path, soap=True, wsdl=str(wsdl_path))
    fake = _WsdlSoapHttp()
    scanner.http = fake  # type: ignore[assignment]
    asyncio.run(scanner._run_soap_probe("https://target.test/service.asmx"))

    assert fake.posts, "WSDL operations were never delivered"
    url, kwargs = fake.posts[0]
    assert url == "https://target.test/service.asmx"
    assert kwargs["headers"]["SOAPAction"] == '"http://tempuri.org/GetUser"'
    assert "tns:GetUser" in str(kwargs["data"])
    entries = [f for f in (*scanner.findings, *scanner.leads) if f.kind.startswith("SOAP")]
    assert entries
    assert entries[0].parameter == "GetUser"


class _RemoteWsdlSoapHttp(_WsdlSoapHttp):
    async def get(self, url: str, **kwargs: Any) -> _SoapResponse:
        if url.endswith("?wsdl"):
            return _SoapResponse(WSDL_DOCUMENT)
        return await super().get(url, **kwargs)


def test_soap_probe_fetches_remote_wsdl(tmp_path: Path) -> None:
    scanner = _scanner(
        tmp_path, soap=True, wsdl="https://target.test/service.asmx?wsdl"
    )
    fake = _RemoteWsdlSoapHttp()
    scanner.http = fake  # type: ignore[assignment]
    asyncio.run(scanner._run_soap_probe("https://target.test/service.asmx"))
    assert fake.posts
    _url, kwargs = fake.posts[0]
    assert kwargs["headers"]["SOAPAction"] == '"http://tempuri.org/GetUser"'


def test_soap_out_of_scope_wsdl_endpoint_is_skipped(tmp_path: Path) -> None:
    wsdl_path = tmp_path / "service.wsdl"
    wsdl_path.write_text(
        WSDL_DOCUMENT.replace("https://target.test/service.asmx", "https://other.test/svc"),
        encoding="utf-8",
    )
    scanner = _scanner(tmp_path, soap=True, wsdl=str(wsdl_path))
    fake = _WsdlSoapHttp()
    scanner.http = fake  # type: ignore[assignment]
    asyncio.run(scanner._run_soap_probe("https://target.test/service.asmx"))
    assert all(url != "https://other.test/svc" for url, _kwargs in fake.posts)


def test_selectolax_or_bs4_script_extraction() -> None:
    scripts = extract_scripts(
        "https://target.test/",
        '<html><script src="/a.js"></script><script>var x=1;</script></html>',
    )
    assert {script.url for script in scripts} == {
        "https://target.test/a.js",
        "https://target.test/",
    }
    assert any(script.inline and "var x=1" in script.content for script in scripts)


def test_manual_validation_fallback_matches_contract() -> None:
    from xoxss.interfaces.validation import _manual_validate

    assert _manual_validate({"url": "https://target.test/x", "timeout": 10}) == {
        "url": "https://target.test/x",
        "max_payloads": 4,
        "browser": False,
        "timeout": 10.0,
    }
    with pytest.raises(ValueError):
        _manual_validate({"url": "https://target.test/x", "max_payloads": "many"})
    with pytest.raises(ValueError):
        _manual_validate({"url": "https://target.test/x", "timeout": 999})


def test_rest_request_validation() -> None:
    normalized = validate_scan_request(
        {"url": "https://target.test/x", "max_payloads": 3, "timeout": 5}
    )
    assert normalized == {
        "url": "https://target.test/x",
        "max_payloads": 3,
        "browser": False,
        "timeout": 5.0,
    }
    for bad in (
        {},
        {"url": "ftp://target.test/x"},
        {"url": "https://user:pass@target.test/x"},
        {"url": "https://target.test/x", "max_payloads": 0},
        {"url": "https://target.test/x", "timeout": 0},
    ):
        with pytest.raises(ValueError):
            validate_scan_request(bad)


def test_job_retention_is_bounded() -> None:
    jobs = JobStore()
    with jobs._lock:
        for index in range(MAX_TRACKED_JOBS + 25):
            jobs._jobs[f"job{index}"] = {"status": "complete", "result": None, "error": ""}
        jobs._jobs["running"] = {"status": "running", "result": None, "error": ""}
        jobs._evict_locked()
        assert len(jobs._jobs) <= MAX_TRACKED_JOBS
        assert "running" in jobs._jobs


def test_openapi_discovery_and_ingestion_flags_coexist() -> None:
    from xoxss.app import _parse_args

    args, _explicit, _god = _parse_args(
        ["--openapi", "https://target.test/", "--openapi-file", "spec.json"]
    )
    assert args.openapi is True
    assert args.openapi_file == "spec.json"
    assert args.target == ["https://target.test/"]


def test_wsdl_ingestion_seeds_targets_and_params(tmp_path: Path) -> None:
    import argparse

    from xoxss.app import _apply_ingestion

    wsdl_path = tmp_path / "service.wsdl"
    wsdl_path.write_text(WSDL_DOCUMENT, encoding="utf-8")
    namespace = argparse.Namespace(
        target=[],
        har_file="",
        request_file="",
        openapi_file="",
        postman_file="",
        wsdl=str(wsdl_path),
        ingested_params=None,
    )
    code = _apply_ingestion(namespace, Console(quiet=True, log_file=None))
    assert code is None
    assert "https://target.test/service.asmx" in namespace.target
    assert {"GetUser", "ListUsers", "id", "name", "filter"} <= set(namespace.ingested_params)


def test_structured_injection_fixture_is_still_valid() -> None:
    # Keep the injector's XML guard pinned after the compat swap.
    from xoxss.injector import build_soap_envelope

    with pytest.raises(ValueError):
        build_soap_envelope('<!DOCTYPE x [<!ENTITY e "boom">]><root/>', "x")
    envelope = build_soap_envelope(None, "<script>x</script>")
    assert "&lt;script&gt;" in envelope


class _GraphQLResponse:
    def __init__(self, text: str) -> None:
        self.text = text
        self.error = None
        self.status = 200

    def header(self, name: str, default: str = "") -> str:
        return "application/json" if name.lower() == "content-type" else default


class _RecordingGraphQLHttp:
    def __init__(self) -> None:
        self.posts: List[Dict[str, Any]] = []

    async def post(self, url: str, **kwargs: Any) -> _GraphQLResponse:
        self.posts.append(kwargs)
        return _GraphQLResponse('{"data": {"__schema": {"types": []}}}')


class _MutationVector:
    operation = type("Operation", (), {"value": "mutation"})()
    argument = "input"
    field = "changePassword"
    payload_template = "<script>alert(1)</script>"


class _MutationAnalyzer:
    INTROSPECTION_QUERY = "query Introspection { __schema { types { name } } }"

    def extract_fields_from_schema(self, _payload: Any) -> List[Any]:
        return [object()]

    def generate_xss_vectors(self, _fields: Any, _marker: str) -> List[Any]:
        return [_MutationVector()]


def test_graphql_mutations_are_never_sent_automatically(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, graphql_xss=True)
    fake = _RecordingGraphQLHttp()
    scanner.http = fake  # type: ignore[assignment]
    scanner.graphql_xss = _MutationAnalyzer()  # type: ignore[assignment]
    asyncio.run(scanner._run_graphql_xss("https://target.test/graphql"))
    # Only the read-only introspection request is delivered; the mutation
    # vector is skipped by design because it can change server state.
    assert len(fake.posts) == 1
    assert "__schema" in str(fake.posts[0]["json_body"]["query"])
