"""Explainer implementations — the LLM is injected, never required."""

from packetlens.explain import LlmExplainer, TemplateExplainer, build_prompt
from packetlens.models import Finding, Report, Severity


def _report(*findings: Finding) -> Report:
    report = Report(source="x.pcap", packets=100, flows=10, duration_seconds=60.0)
    for finding in findings:
        report.add(finding)
    return report


def _finding(detector_id: str = "NET101", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        detector_id=detector_id,
        severity=severity,
        title="Periodic beaconing",
        description="d",
        evidence="cv=0.05",
        source="10.0.0.5:1234",
        destination="203.0.113.9:443",
    )


def test_template_explainer_handles_clean_report():
    text = TemplateExplainer().explain(_report())
    assert "No anomalies" in text


def test_template_explainer_summarises_findings():
    text = TemplateExplainer().explain(_report(_finding(), _finding("NET102")))
    assert "NET101" in text
    assert "NET102" in text
    assert "HIGH" in text


def test_template_explainer_recommends_triage_for_high_severity():
    text = TemplateExplainer().explain(_report(_finding(severity=Severity.CRITICAL)))
    assert "confirm" in text.lower()


def test_template_explainer_is_deterministic():
    report = _report(_finding())
    assert TemplateExplainer().explain(report) == TemplateExplainer().explain(report)


def test_llm_explainer_uses_injected_client():
    captured = {}

    def fake_client(prompt: str) -> str:
        captured["prompt"] = prompt
        return "summary text"

    result = LlmExplainer(fake_client).explain(_report(_finding()))
    assert result == "summary text"
    assert "NET101" in captured["prompt"]


def test_prompt_forbids_inventing_findings():
    prompt = build_prompt(_report(_finding()))
    assert "Do not" in prompt
    assert "invent" in prompt


def test_prompt_includes_findings_json():
    prompt = build_prompt(_report(_finding()))
    assert "NET101" in prompt
    assert "cv=0.05" in prompt
