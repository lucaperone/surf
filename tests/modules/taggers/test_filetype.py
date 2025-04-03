from surf.core.config import load_config
from surf.core.report import SurfReport, SurfWarning
from surf.taggers.filetype import FileTypeTagger, FileTypeTaggerConfig
from tests.utils import create_temp_config

warning_args = {
    "title": "test",
    "line_number": 1,
    "description": "test",
    "scanner": "test",
}


def test_filetype_tagger_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "taggers": [
            {
                "module": "surf.taggers.filetype.FileTypeTagger",
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.taggers is not None
    assert isinstance(config.taggers[0].config, FileTypeTaggerConfig)
    assert config.taggers[0].module == "surf.taggers.filetype.FileTypeTagger"
    assert config.taggers[0].config.category == "filetype"


def test_filetype_tagger() -> None:
    """Tests filtering warnings with keep_none set to True."""
    config = FileTypeTaggerConfig(category="filetype")
    tagger = FileTypeTagger(config=config)

    warning = SurfWarning(**warning_args, file_path="test.py")
    report = SurfReport(title="test", warnings=[warning])
    category_tags = tagger.tag_warning(warning, report)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [".py"]

    warning = SurfWarning(**warning_args, file_path="test.py.js")
    report = SurfReport(title="test", warnings=[warning])
    category_tags = tagger.tag_warning(warning, report)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [".js"]

    warning = SurfWarning(**warning_args, file_path="test.")
    report = SurfReport(title="test", warnings=[warning])
    category_tags = tagger.tag_warning(warning, report)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == ["."]

    warning = SurfWarning(**warning_args, file_path="test")
    report = SurfReport(title="test", warnings=[warning])
    category_tags = tagger.tag_warning(warning, report)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [""]

    warning = SurfWarning(**warning_args, file_path=None)
    report = SurfReport(title="test", warnings=[warning])
    category_tags = tagger.tag_warning(warning, report)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [""]
