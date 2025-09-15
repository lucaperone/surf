from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.taggers.filetype import (
    FileTypeTagger,
    FileTypeTaggerConfig,
)
from tests.utils_for_tests import create_temp_config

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
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "taggers": [
            {
                "module": "surf.modules.processors.taggers.filetype.FileTypeTagger",
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.taggers is not None
    assert isinstance(config.taggers[0].config, FileTypeTaggerConfig)
    assert config.taggers[0].module == "surf.modules.processors.taggers.filetype.FileTypeTagger"
    assert config.taggers[0].config.category == "filetype"


def test_filetype_tagger() -> None:
    """Tests filtering warnings with keep_none set to True."""
    config = FileTypeTaggerConfig(category="filetype")
    tagger = FileTypeTagger(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, file_path="test.py")
    category_tags = tagger.tag_warning(warning)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [".py"]

    warning = SurfWarning(**warning_args, file_path="test.py.js")
    category_tags = tagger.tag_warning(warning)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [".js"]

    warning = SurfWarning(**warning_args, file_path="test.")
    category_tags = tagger.tag_warning(warning)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == ["."]

    warning = SurfWarning(**warning_args, file_path="test")
    category_tags = tagger.tag_warning(warning)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [""]

    warning = SurfWarning(**warning_args, file_path=None)
    category_tags = tagger.tag_warning(warning)
    assert category_tags[0]["category"] == "filetype"
    assert category_tags[0]["tags"] == [""]
