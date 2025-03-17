# SURF

SURF, aka SAST Universal Report Framework, is a modular framework for processing Static Application Security Testing (SAST) reports. It provides a flexible pipeline for importing, tagging, mitigating false positives, and exporting SAST results.

## Features

- **Modular Architecture:** Easily extendable with custom importers, taggers, false-positive mitigation modules, and exporters.
- **Configuration-Driven:** Configure the pipeline using a YAML file.
- **Unified Report Format:** Uses a consistent internal report format (SurfReport) for seamless processing.
- **False-Positive Mitigation:** Incorporates machine learning and rule-based techniques to reduce false positives.
- **Typing:** Uses mypy to enforce static typing for improved code quality.

## Getting Started

### Prerequisites

- Python 3.8+
- Poetry (recommended for dependency management)

### Installation

1.  Clone the repository:

    ```bash
    git clone <repository_url>
    cd surf
    ```

2.  Install dependencies using Poetry:

    ```bash
    poetry install
    ```

### Usage

1.  Create a configuration file (`config.yaml`) to define the pipeline. See `config.yaml` for an example.
2.  Run the tool:

    ```bash
    poetry run surf --config config.yaml
    ```

    - This will process the SAST reports according to the configuration and generate the output files.

### Configuration

The `config.yaml` file defines the pipeline stages and module configurations.

```yaml
importers:
  - class: surf_sast_framework.importers.bandit.BanditImporter
    config:
      file_path: "bandit.json"
  - class: surf_sast_framework.importers.semgrep.SemgrepImporter
    config:
      file_path: "semgrep.json"
merge:
  remove_duplicates: true
taggers:
  - class: surf_sast_framework.taggers.severity.SeverityTagger
  - class: surf_sast_framework.taggers.file_type.FileTypeTagger
fpm:
  - class: surf_sast_framework.fpm.regex.RegexFPM
    config:
      rules:
        - pattern: "Potential .* injection"
          score: 0.1
        - pattern: "Unused variable"
          score: 0.8
  - class: surf_sast_framework.fpm.ml_model.MLModelFPM
    config:
      model_path: "path/to/model.pkl"
      weight: 0.7
exporters:
  - class: surf_sast_framework.exporters.json.JSONExporter
    config:
      output_path: "surf_report.json"
  - class: surf_sast_framework.exporters.csv.CSVExporter
    config:
      output_path: "surf_report.csv"
```

### Development

- **Run Tests:**

  ```bash
  poetry run pytest
  ```

- **Run Type Checking:**

  ```bash
  poetry run mypy .
  ```

- **Format Code:**

  ```bash
  poetry run black .
  ```

- **Sort Imports:**

  ```bash
  poetry run isort .
  ```

- **Lint Code:**

  ```bash
  poetry run flake8 .
  ```

- **Run all**

  ```bash
  poetry run tox
  ```

### Contributing

Contributions are welcome! Please submit a pull request or open an issue.

### License

MIT License
