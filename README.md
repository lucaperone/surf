# SURF

SURF, aka SAST Universal Report Framework, is a modular framework for processing Static Application Security Testing (SAST) reports. It provides a flexible pipeline for importing, tagging, mitigating false positives, and exporting SAST results.

## Features

- **Modular Architecture:** Easily extendable with custom importers, taggers, false-positive mitigation modules, filters, sorters, and exporters.
- **Configuration-Driven:** Configure the pipeline using a YAML file.
- **Unified Report Format:** Uses a consistent internal report format (SurfReport) for seamless processing.
- **False-Positive Mitigation:** Easily incorporate techniques to reduce false positives.
- **Typing:** Uses mypy to enforce static typing for improved code quality.

## Getting Started

### Prerequisites

- Python 3.9+
- Poetry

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
importer:
  module: surf.importers.sonarqube_json.SonarQubeJsonImporter
  config:
    file: tests/inputs/yavdb_sonarQube_os.json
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
  - module: surf.exporters.sonarqube_json.SonarQubeJsonExporter
    config:
      output_file: tests/outputs/output_sonarqube.json
  - module: surf.exporters.defectdojo_json.DefectDojoJsonExporter
    config:
      output_file: tests/outputs/output_defectdojo.json
  - module: surf.exporters.defectdojo_csv.DefectDojoCsvExporter
    config:
      output_file: tests/outputs/output_defectdojo.csv
```

### Development

- **Run Tests:**

  ```
  poetry run pytest
  ```

  or

  ```
  poetry run tox -e test
  ```

- **Run Type Checking:**

  ```
  poetry run mypy .
  ```

  or

  ```
  poetry run tox -e types
  ```

- **Format Code:**

  ```
  poetry run tox -e format
  ```

- **Run all:**

  ```
  poetry run tox [--parallel]
  ```

### Contributing

Contributions are welcome! Please submit a pull request or open an issue.

### License

MIT License
