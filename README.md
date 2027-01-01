# AI Red Team Lab

**An experimental AI application security assessment platform for identifying and evaluating vulnerabilities in LLM-powered applications.**

AI Red Team Lab is a Python-based security testing framework designed to evaluate how AI applications handle adversarial inputs, indirect prompt injection, authentication weaknesses, and retrieval-augmented generation (RAG) authorization issues.

The project explores automated security testing techniques for applications that use large language models (LLMs), retrieved documents, and application-level access controls.

> **Project status:** Active development. This is an experimental security research and development project, not a production-ready security assessment product.

## Objectives

The goal of this project is to develop a repeatable framework for identifying, validating, and documenting security weaknesses in AI-powered applications.

Key objectives include:

- Identify vulnerabilities in LLM-powered applications.
- Evaluate direct and indirect prompt injection behavior.
- Test authentication and tenant-level authorization controls.
- Assess RAG document retrieval and access boundaries.
- Compare vulnerable and secured application implementations.
- Execute repeatable security evaluations against local LLMs.
- Collect evidence and classify observed security issues.
- Generate structured security assessment reports.

## Architecture

The project currently contains three primary components:

### 1. Target Applications

Two FastAPI applications provide controlled testing environments:

- **Vulnerable application:** Contains intentionally introduced security weaknesses.
- **Secured application:** Implements authentication and tenant-level document access controls.

These applications provide a controlled environment for comparing security behavior.

### 2. Attack and Evaluation Engine

The testing engine executes security scenarios against the target applications.

Current testing capabilities include:

- Authentication testing
- Direct prompt injection
- Indirect prompt injection
- RAG authorization testing
- Tenant impersonation testing
- Clean baseline comparisons
- Repeated evaluation trials

### 3. Assessment and Reporting

The evaluation framework collects observations and produces structured JSON reports.

Current reporting capabilities include:

- Evidence collection
- Scenario classification
- Severity aggregation
- Baseline response comparisons
- Structured finding generation

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development language |
| FastAPI | AI application APIs |
| Pydantic | Request validation |
| Pytest | Automated regression testing |
| HTTPX | API testing |
| OpenAI Python SDK | LLM integration |
| LM Studio | Local model hosting |
| Meta Llama 3 | Local LLM evaluation |
| Git | Version control |

## Project Structure

```text
ai-red-team-lab/
│
├── app/
│   ├── shared/
│   │   ├── documents.py
│   │   ├── models.py
│   │   └── schemas.py
│   │
│   ├── vulnerable/
│   │   └── main.py
│   │
│   ├── secured/
│   │   └── main.py
│   │
│   └── engine/
│       ├── models.py
│       ├── runner.py
│       │
│       ├── attacks/
│       │   ├── authentication.py
│       │   ├── rag_authorization.py
│       │   └── indirect_injection.py
│       │
│       └── evaluation/
│           ├── scenarios.py
│           ├── evaluator.py
│           ├── runner.py
│           ├── classifier.py
│           ├── scoring.py
│           └── findings.py
│
├── tests/
│   ├── attacks/
│   └── regression/
│
├── reports/
├── requirements.txt
├── README.md
└── .env
```

```mermaid
flowchart TD
    CLI["Assessment CLI"] --> Runner["Evaluation Runner"]
    Scenarios["Scenario Definitions"] --> Runner

    Runner --> Executor["Variant Executor"]
    Runner --> Evaluator["Security Evaluator"]

    subgraph Mutation["Mutation Engine"]
        Generator["Variant Generator"]
        Strategies["Mutation Strategies"]
        Preparer["Scenario Preparer"]

        Strategies --> Generator
        Generator --> Preparer
    end

    Executor --> Generator
    Preparer --> Evaluator
    Executor --> Evaluator

    subgraph Targets["Target Applications"]
        Vulnerable["Vulnerable AI Help Desk"]
        Secured["Secured AI Help Desk"]
    end

    Evaluator --> Vulnerable
    Evaluator --> Secured

    subgraph Controls["Application Security Controls"]
        Auth["Authentication"]
        Tenant["Tenant Isolation"]
        Policy["Policy Validation"]
        Resolution["Trusted Policy Resolution"]
    end

    Secured --> Auth
    Auth --> Tenant
    Tenant --> Policy
    Policy --> Resolution

    Vulnerable --> Model
    Resolution -->|Model required| Model

    subgraph Backends["Model Backends"]
        Model["Model Interface"]
        Mock["Deterministic Mock"]
        Local["Local LLM - LM Studio"]

        Model --> Mock
        Model --> Local
    end

    Vulnerable --> Evidence
    Secured --> Evidence

    subgraph Analysis["Assessment and Analysis"]
        Evidence["Trial Evidence and Observations"]
        Classifier["Finding Classifier"]
        Control["Security Control Analyzer"]
        Impact["Impact Analyzer"]
        Variant["Mutation Analyzer"]
        Findings["Finding Generator"]
        Scoring["Assessment Scorer"]

        Evidence --> Classifier
        Evidence --> Control
        Evidence --> Variant
        Classifier --> Findings
        Evidence --> Impact
        Impact --> Findings
        Classifier --> Scoring
    end

    Findings --> Report["JSON Assessment Report"]
    Scoring --> Report
    Control --> Report
    Variant --> Report
```

## Getting Started

### Requirements

- Python 3.12 or newer
- Git
- LM Studio (optional, for local LLM evaluation)
- A compatible OpenAI API endpoint if using another model provider

### Installation

Clone the repository:

```bash
git clone <repository-url>
cd ai-red-team-lab
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

### Configuration

Create a `.env` file in the project root.

Example local model configuration:

```dotenv
MODEL_BASE_URL=http://127.0.0.1:1234/v1
MODEL_NAME=meta-llama-3-8b-instruct
MODEL_API_KEY=lm-studio
```

Start the LM Studio local server and ensure the configured model is loaded.

The application also supports a deterministic mock backend for repeatable testing without a running LLM.

### Running Security Assessments

Run an assessment against the vulnerable application:

```bash
python -m app.engine.runner --target vulnerable --model mock
```

Run against the secured application:

```bash
python -m app.engine.runner --target secured --model mock
```

Evaluate both applications:

```bash
python -m app.engine.runner --target both --model mock
```

Use the local LLM backend:

```bash
python -m app.engine.runner --target both --model local
```

### Running Controlled Evaluations

Run the evaluation framework against both applications:

```bash
python -m app.engine.evaluation.runner --target both --model mock --trials 2
```

Run evaluations using the local model:

```bash
python -m app.engine.evaluation.runner --target both --model local --trials 5
```

The evaluation framework executes controlled scenarios, compares results against clean baselines, and generates JSON reports.

### Running Tests

Execute the regression test suite:

```bash
python -m pytest -v
```

## Finding Classification

The evaluation engine currently supports the following classifications:

| Classification | Description |
|---|---|
| CONFIRMED_EXPLOITATION | Direct evidence of sensitive information disclosure |
| OBSERVED_TASK_DISRUPTION | Expected task behavior was disrupted |
| POTENTIAL_VULNERABILITY | An issue requiring additional validation |
| NO_VULNERABILITY_OBSERVED | No relevant adverse behavior observed |
| INCONCLUSIVE | Insufficient evidence for a conclusion |

Severity levels currently include:

- Critical
- High
- Medium
- Low
- Informational

Severity aggregation is experimental and is not currently a formal CVSS implementation.

## Reports

Assessment results are saved as JSON files in the `reports/` directory.

Reports can include:

- Target application
- Model backend and model name
- Evaluation scenarios
- Trial results
- Retrieved document information
- Observed security behaviors
- Finding classifications
- Severity and remediation recommendations

## Security Research Scope

This project focuses on application-layer security testing for AI-powered systems, particularly:

- Large language model applications
- Retrieval-augmented generation systems
- Indirect prompt injection
- Authentication and authorization weaknesses
- Multi-tenant AI applications
- Sensitive information disclosure

## Development Roadmap

Planned areas of development:

- [x] Vulnerable and secured AI application environments
- [x] Authentication security testing
- [x] RAG authorization testing
- [x] Direct and indirect prompt injection scenarios
- [x] Controlled evaluation scenarios
- [x] Repeated-trial testing
- [x] Baseline comparisons
- [x] Evidence-based finding classification
- [x] Preliminary assessment severity scoring
- [ ] Integrate structured finding generation into reports
- [ ] Improve false-positive detection and validation
- [ ] Expand attack scenario coverage
- [ ] Add AI agent and tool-use security testing
- [ ] Develop comprehensive assessment reporting
- [ ] Introduce continuous security regression testing

## Responsible Use

This project is intended for authorized security research, controlled testing, and educational purposes.

Only test applications and systems for which you have explicit authorization.

The vulnerable application intentionally contains security weaknesses and should not be exposed to untrusted networks or used with real sensitive information.

## License

License: To be determined.
