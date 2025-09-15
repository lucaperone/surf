# SURF

SURF, aka Security Universal Report Framework, is a modular framework for processing Security Testing reports. It provides a flexible pipeline for importing, tagging/filtering/sorting, mitigating false positives, and exporting security results.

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

    - This will process the reports according to the configuration and generate the output files.

### Configuration

The `config.yaml` file defines the pipeline stages and module configurations.

```yaml
accessor:
  module: surf.modules.accessors.simple_java.SimpleJavaAccessor
  target_app_path: path/to/your/maven/project
  config:
    test_command: ["mvn", "clean", "test"]
    debug: false
    agent_jar_path: path/to/surf/modules/accessors/trace_runners/java/target/FusionAgent-1.0-SNAPSHOT.jar
    filters_file: ../filters-gemini-maven.json
    trace_file: ../trace-gemini-maven.json
    build_system_type: maven
    jvm_arg_property: argLine
    delete_trace_file: false
    delete_filters_file: false
    delete_temp_trace_files: false

importer:
  module: surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter
  config:
    files: [../dummy-maven.json]

pre_processors:
  - module: surf.modules.processors.taggers.filetype.FileTypeTagger
    config: {}

  - module: surf.modules.processors.filters.tags.TagsFilter
    config:
      category: "filetype"
      action: "delete"
      match: "any"
      tags: ["xml"]

fpm:
  - module: surf.modules.fpm.snyk_trace.SnykTraceFpm
    weight: 1.0
    config:
      extractor:
        cache_path: path/to/surf/modules/fpm/method_ids/caches/Gemini_2.5_flash-cache.db
        refresh_cache: false
        cache_empty: true
        cache_only: false
        module: surf.modules.fpm.method_ids.extractors.description_gemini.DescriptionGeminiExtractor
        config: { model: "Gemini-2.5-pro" }
post_processors:
  - module: surf.modules.processors.sorters.severity.SeveritySorter
    config: {}

exporters:
  - module: surf.modules.exporters.surf_json.SurfJsonExporter
    config:
      output_file: path/to/report.json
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
