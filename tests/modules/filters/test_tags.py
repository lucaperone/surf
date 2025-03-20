from surf.core.config import load_config
from surf.core.report import SurfReport, SurfWarning
from surf.filters.tags import TagsFilter, TagsFilterConfig
from tests.utils import create_temp_config

warning_args = {
    "title": "test",
    "file_path": "test.py",
    "line_number": 1,
    "description": "test",
    "scanner": "test",
}


def test_tags_filter_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "filters": [
            {
                "module": "surf.filters.tags.TagsFilter",
                "config": {
                    "category": "category",
                    "tags": ["tag1", "tag2"],
                    "action": "delete",
                    "match": "any",
                    "case_sensitive": False,
                },
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.filters is not None
    assert isinstance(config.filters[0].config, TagsFilterConfig)
    assert config.filters[0].module == "surf.filters.tags.TagsFilter"
    assert config.filters[0].config.category == "category"
    assert config.filters[0].config.tags == ["tag1", "tag2"]
    assert config.filters[0].config.action == "delete"
    assert config.filters[0].config.match == "any"


def test_case_sensitive() -> None:
    """Tests filtering warnings with case sensitive tags."""
    config = TagsFilterConfig(
        category="category", tags=["Tag1", "tag2"], action="delete", match="any", case_sensitive=True
    )
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["Tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "Tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["Tag1", "Tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    config = TagsFilterConfig(
        category="category", tags=["Tag1", "tag2"], action="delete", match="all", case_sensitive=True
    )
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["Tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["Tag1", "tag2", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["Tag1", "Tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False


def test_delete_any() -> None:
    """Tests filtering warnings with delete action and any match."""
    config = TagsFilterConfig(category="category", tags=["tag1", "tag2"], action="delete", match="any")
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag3", "tag4"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False


def test_keep_any() -> None:
    """Tests filtering warnings with keep action and any match."""
    config = TagsFilterConfig(category="category", tags=["tag1", "tag2"], action="keep", match="any")
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag3", "tag4"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True


def test_delete_all() -> None:
    """Tests filtering warnings with delete action and all match."""
    config = TagsFilterConfig(category="category", tags=["tag1", "tag2"], action="delete", match="all")
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag3", "tag4"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False


def test_keep_all() -> None:
    """Tests filtering warnings with keep action and all match."""
    config = TagsFilterConfig(category="category", tags=["tag1", "tag2"], action="keep", match="all")
    filter = TagsFilter(config=config)

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag3", "tag4"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": ["tag1", "tag2", "tag3"]})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, tags={"category": []})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, tags={})
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True
