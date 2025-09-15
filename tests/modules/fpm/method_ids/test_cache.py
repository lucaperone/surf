import json
import sqlite3
from pathlib import Path
from typing import List

import pytest
from pytest_mock import MockerFixture

from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.utils.typing import MethodID

# --- Fixtures ---


@pytest.fixture
def temp_db_path(tmp_path: Path) -> str:
    """Fixture to create a temporary database path."""
    return str(tmp_path / "test_cache.db")


@pytest.fixture
def cache(temp_db_path: str) -> MethodIdCache:
    """Fixture to create a MethodIdCache instance."""
    return MethodIdCache(temp_db_path)


@pytest.fixture
def cache_with_data(temp_db_path: str) -> MethodIdCache:
    """Fixture to create a MethodIdCache instance with sample data."""
    cache = MethodIdCache(temp_db_path)

    # Sample method IDs
    method_ids_1: List[MethodID] = [
        {"module_name": "com.example.service", "class_name": "UserService", "method_name": "authenticate"},
        {"module_name": "com.example.util", "class_name": "ValidationUtil", "method_name": "validateEmail"},
    ]

    method_ids_2: List[MethodID] = [
        {"module_name": "com.example.security", "class_name": "SecurityManager", "method_name": "checkPermissions"}
    ]

    cache.set("test_id_1", json.dumps(method_ids_1), "Test description 1")
    cache.set("test_id_2", json.dumps(method_ids_2), "Test description 2")

    return cache


@pytest.fixture
def sample_method_ids() -> List[MethodID]:
    """Fixture to provide sample method IDs."""
    return [
        {"module_name": "com.example.api", "class_name": "ApiController", "method_name": "handleRequest"},
        {"module_name": "com.example.data", "class_name": "DatabaseManager", "method_name": "executeQuery"},
    ]


# --- Initialization Tests ---


class TestMethodIdCacheInit:
    """Test MethodIdCache initialization."""

    def test_init_creates_database_file(self, temp_db_path: str) -> None:
        """Test that initialization creates the database file."""
        assert not Path(temp_db_path).exists()

        cache = MethodIdCache(temp_db_path)

        assert Path(temp_db_path).exists()
        cache.close()

    def test_init_creates_table(self, temp_db_path: str) -> None:
        """Test that initialization creates the responses table."""
        cache = MethodIdCache(temp_db_path)

        # Check that the table exists by querying its structure
        cursor = cache.cursor
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='responses'")
        result = cursor.fetchone()

        assert result is not None
        assert result[0] == "responses"
        cache.close()

    def test_init_table_schema(self, temp_db_path: str) -> None:
        """Test that the table has the correct schema."""
        cache = MethodIdCache(temp_db_path)

        cursor = cache.cursor
        cursor.execute("PRAGMA table_info(responses)")
        columns = cursor.fetchall()

        expected_columns = [
            (0, "id", "TEXT", 0, None, 1),  # (cid, name, type, notnull, dflt_value, pk)
            (1, "method_id", "TEXT", 0, None, 0),
            (2, "description", "TEXT", 0, None, 0),
        ]

        assert columns == expected_columns
        cache.close()

    def test_init_with_existing_database(self, temp_db_path: str) -> None:
        """Test initialization with an existing database file."""
        # Create first cache instance and add data
        cache1 = MethodIdCache(temp_db_path)
        cache1.set("existing_id", "[]", "Existing data")
        cache1.close()

        # Create second cache instance with same database
        cache2 = MethodIdCache(temp_db_path)
        result = cache2.get("existing_id")

        assert result == []
        cache2.close()

    def test_init_in_memory_database(self) -> None:
        """Test initialization with in-memory database."""
        cache = MethodIdCache(":memory:")

        # Verify it works
        cache.set("memory_test", "[]", "Memory test")
        result = cache.get("memory_test")

        assert result == []
        cache.close()


# --- Get Method Tests ---


class TestGet:
    """Test the get method."""

    def test_get_existing_id(self, cache_with_data: MethodIdCache) -> None:
        """Test retrieving an existing entry."""
        result = cache_with_data.get("test_id_1")

        assert result is not None
        assert len(result) == 2
        assert result[0]["module_name"] == "com.example.service"
        assert result[0]["class_name"] == "UserService"
        assert result[0]["method_name"] == "authenticate"
        cache_with_data.close()

    def test_get_non_existing_id(self, cache: MethodIdCache) -> None:
        """Test retrieving a non-existing entry."""
        result = cache.get("non_existing_id")

        assert result is None
        cache.close()

    def test_get_empty_method_ids(self, cache: MethodIdCache) -> None:
        """Test retrieving an entry with empty method IDs."""
        cache.set("empty_id", "[]", "Empty method IDs")
        result = cache.get("empty_id")

        assert result == []
        cache.close()

    def test_get_single_method_id(self, cache: MethodIdCache) -> None:
        """Test retrieving an entry with a single method ID."""
        single_method_id = [{"module_name": "com.test", "class_name": "TestClass", "method_name": "testMethod"}]

        cache.set("single_id", json.dumps(single_method_id), "Single method ID")
        result = cache.get("single_id")

        assert result == single_method_id
        cache.close()

    def test_get_with_none_values(self, cache: MethodIdCache) -> None:
        """Test retrieving method IDs with None values."""
        method_ids_with_none = [{"module_name": None, "class_name": "TestClass", "method_name": None}]

        cache.set("none_values", json.dumps(method_ids_with_none), "Method ID with None values")
        result = cache.get("none_values")

        assert result == method_ids_with_none
        cache.close()

    def test_get_invalid_json(self, temp_db_path: str) -> None:
        """Test retrieving an entry with invalid JSON."""
        cache = MethodIdCache(temp_db_path)

        # Manually insert invalid JSON
        cache.cursor.execute(
            "INSERT INTO responses (id, method_id, description) VALUES (?, ?, ?)",
            ("invalid_json", "invalid json data", "Invalid JSON test"),
        )
        cache.conn.commit()

        with pytest.raises(json.JSONDecodeError):
            cache.get("invalid_json")

        cache.close()


# --- Get All Method Tests ---


class TestGetAll:
    """Test the get_all method."""

    def test_get_all_with_data(self, cache_with_data: MethodIdCache) -> None:
        """Test retrieving all entries when data exists."""
        results = cache_with_data.get_all()

        assert len(results) == 2

        # Sort results by id for consistent testing
        results.sort(key=lambda x: x[0])

        assert results[0][0] == "test_id_1"
        assert len(results[0][1]) == 2
        assert results[0][2] == "Test description 1"

        assert results[1][0] == "test_id_2"
        assert len(results[1][1]) == 1
        assert results[1][2] == "Test description 2"

        cache_with_data.close()

    def test_get_all_empty_cache(self, cache: MethodIdCache) -> None:
        """Test retrieving all entries from empty cache."""
        results = cache.get_all()

        assert results == []
        cache.close()

    def test_get_all_single_entry(self, cache: MethodIdCache) -> None:
        """Test retrieving all entries with single entry."""
        method_ids = [{"module_name": "test", "class_name": "Test", "method_name": "test"}]
        cache.set("single", json.dumps(method_ids), "Single entry")

        results = cache.get_all()

        assert len(results) == 1
        assert results[0][0] == "single"
        assert results[0][1] == method_ids
        assert results[0][2] == "Single entry"

        cache.close()

    def test_get_all_preserves_order(self, cache: MethodIdCache) -> None:
        """Test that get_all preserves insertion order (SQLite row order)."""
        # Insert entries in specific order
        for i in range(5):
            cache.set(f"id_{i}", "[]", f"Description {i}")

        results = cache.get_all()

        # SQLite typically preserves insertion order for simple cases
        assert len(results) == 5
        for i, (id_val, _, description) in enumerate(results):
            assert id_val == f"id_{i}"
            assert description == f"Description {i}"

        cache.close()


# --- Set Method Tests ---


class TestSet:
    """Test the set method."""

    def test_set_new_entry(self, cache: MethodIdCache, sample_method_ids: List[MethodID]) -> None:
        """Test setting a new entry."""
        method_ids_json = json.dumps(sample_method_ids)
        cache.set("new_id", method_ids_json, "New entry description")

        result = cache.get("new_id")
        assert result == sample_method_ids
        cache.close()

    def test_set_replace_existing(self, cache_with_data: MethodIdCache) -> None:
        """Test replacing an existing entry."""
        new_method_ids = [{"module_name": "new", "class_name": "New", "method_name": "new"}]
        new_method_ids_json = json.dumps(new_method_ids)

        cache_with_data.set("test_id_1", new_method_ids_json, "Updated description")

        result = cache_with_data.get("test_id_1")
        assert result == new_method_ids

        # Verify all entries still exist
        all_results = cache_with_data.get_all()
        assert len(all_results) == 2

        cache_with_data.close()

    def test_set_empty_description(self, cache: MethodIdCache) -> None:
        """Test setting entry with empty description (default)."""
        cache.set("empty_desc", "[]")

        results = cache.get_all()
        assert len(results) == 1
        assert results[0][2] == ""  # Empty description

        cache.close()

    def test_set_explicit_empty_description(self, cache: MethodIdCache) -> None:
        """Test setting entry with explicitly empty description."""
        cache.set("explicit_empty", "[]", "")

        results = cache.get_all()
        assert len(results) == 1
        assert results[0][2] == ""

        cache.close()

    def test_set_with_special_characters(self, cache: MethodIdCache) -> None:
        """Test setting entry with special characters in ID and description."""
        special_id = "test-id_with.special@chars"
        special_description = "Description with special chars: !@#$%^&*()[]{}|\\:;\"'<>,.?/~`"

        cache.set(special_id, "[]", special_description)

        results = cache.get_all()
        assert len(results) == 1
        assert results[0][0] == special_id
        assert results[0][2] == special_description

        cache.close()

    def test_set_commits_immediately(self, temp_db_path: str) -> None:
        """Test that set commits changes immediately."""
        cache1 = MethodIdCache(temp_db_path)
        cache1.set("commit_test", "[]", "Commit test")

        # Create second connection to same database
        cache2 = MethodIdCache(temp_db_path)
        result = cache2.get("commit_test")

        assert result == []

        cache1.close()
        cache2.close()


# --- Set All Method Tests ---


class TestSetAll:
    """Test the set_all method."""

    def test_set_all_multiple_entries(self, cache: MethodIdCache) -> None:
        """Test setting multiple entries at once."""
        responses = [
            ("id_1", json.dumps([]), "Description 1"),
            (
                "id_2",
                json.dumps([{"module_name": "test", "class_name": "Test", "method_name": "test"}]),
                "Description 2",
            ),
            ("id_3", json.dumps([]), "Description 3"),
        ]

        cache.set_all(responses)

        results = cache.get_all()
        assert len(results) == 3

        # Sort for consistent testing
        results.sort(key=lambda x: x[0])

        assert results[0][0] == "id_1"
        assert results[0][1] == []
        assert results[0][2] == "Description 1"

        assert results[1][0] == "id_2"
        assert len(results[1][1]) == 1
        assert results[1][2] == "Description 2"

        cache.close()

    def test_set_all_empty_list(self, cache: MethodIdCache) -> None:
        """Test setting empty list of responses."""
        cache.set_all([])

        results = cache.get_all()
        assert results == []

        cache.close()

    def test_set_all_replace_existing(self, cache_with_data: MethodIdCache) -> None:
        """Test set_all replaces existing entries."""
        new_responses = [
            ("test_id_1", json.dumps([]), "New description 1"),
            ("test_id_3", json.dumps([]), "New description 3"),
        ]

        cache_with_data.set_all(new_responses)

        results = cache_with_data.get_all()
        # Should have 3 entries: updated test_id_1, original test_id_2, new test_id_3
        assert len(results) == 3

        # Check that test_id_1 was updated
        updated_entry = cache_with_data.get("test_id_1")
        assert updated_entry == []

        cache_with_data.close()

    def test_set_all_commits_immediately(self, temp_db_path: str) -> None:
        """Test that set_all commits changes immediately."""
        cache1 = MethodIdCache(temp_db_path)
        responses = [("batch_id", "[]", "Batch test")]
        cache1.set_all(responses)

        # Create second connection
        cache2 = MethodIdCache(temp_db_path)
        result = cache2.get("batch_id")

        assert result == []

        cache1.close()
        cache2.close()

    def test_set_all_single_entry(self, cache: MethodIdCache) -> None:
        """Test set_all with single entry."""
        responses = [("single", "[]", "Single entry")]
        cache.set_all(responses)

        results = cache.get_all()
        assert len(results) == 1
        assert results[0][0] == "single"

        cache.close()


# --- Close Method Tests ---


class TestClose:
    """Test the close method."""

    def test_close_connection(self, cache: MethodIdCache) -> None:
        """Test closing the database connection."""
        # Add some data first
        cache.set("test", "[]", "Test")

        # Close the connection
        cache.close()

        # Attempting to use the cache after closing should raise an error
        with pytest.raises(sqlite3.ProgrammingError, match="Cannot operate on a closed database"):
            cache.get("test")

    def test_close_multiple_times(self, cache: MethodIdCache) -> None:
        """Test that calling close multiple times doesn't cause errors."""
        cache.close()
        cache.close()  # Should not raise an error

    def test_close_empty_cache(self, cache: MethodIdCache) -> None:
        """Test closing an empty cache."""
        cache.close()

        # Should not be able to use after closing
        with pytest.raises(sqlite3.ProgrammingError):
            cache.get_all()


# --- Database Persistence Tests ---


class TestPersistence:
    """Test database persistence across instances."""

    def test_persistence_across_instances(self, temp_db_path: str, sample_method_ids: List[MethodID]) -> None:
        """Test that data persists across cache instances."""
        # First instance: write data
        cache1 = MethodIdCache(temp_db_path)
        cache1.set("persist_test", json.dumps(sample_method_ids), "Persistence test")
        cache1.close()

        # Second instance: read data
        cache2 = MethodIdCache(temp_db_path)
        result = cache2.get("persist_test")

        assert result == sample_method_ids
        cache2.close()

    def test_concurrent_access(self, temp_db_path: str) -> None:
        """Test concurrent access to the same database."""
        cache1 = MethodIdCache(temp_db_path)
        cache2 = MethodIdCache(temp_db_path)

        # Write from first instance
        cache1.set("concurrent_1", "[]", "From cache1")

        # Write from second instance
        cache2.set("concurrent_2", "[]", "From cache2")

        # Read from both instances
        result1 = cache1.get("concurrent_2")
        result2 = cache2.get("concurrent_1")

        assert result1 == []
        assert result2 == []

        cache1.close()
        cache2.close()


# --- Error Handling Tests ---


class TestErrorHandling:
    """Test error handling scenarios."""

    def test_invalid_database_path(self) -> None:
        """Test initialization with invalid database path."""
        # This might not always fail depending on the system
        # but we can test with obviously invalid paths
        with pytest.raises((sqlite3.OperationalError, OSError)):
            MethodIdCache("/invalid/path/that/does/not/exist/cache.db")

    def test_database_permissions(self, tmp_path: Path, mocker: MockerFixture) -> None:
        """Test handling of database permission errors."""
        db_path = str(tmp_path / "readonly_cache.db")

        # Mock sqlite3.connect to raise a permission error
        mock_connect = mocker.patch("sqlite3.connect")
        mock_connect.side_effect = sqlite3.OperationalError("database is locked")

        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            MethodIdCache(db_path)

    def test_corrupted_database(self, temp_db_path: str) -> None:
        """Test handling of corrupted database."""
        # Create a file with invalid content at the database path
        with open(temp_db_path, "w") as f:
            f.write("This is not a valid SQLite database")

        with pytest.raises(sqlite3.DatabaseError):
            MethodIdCache(temp_db_path)

    def test_get_after_close_error_message(self, cache: MethodIdCache) -> None:
        """Test that appropriate error is raised when using cache after close."""
        cache.close()

        with pytest.raises(sqlite3.ProgrammingError) as exc_info:
            cache.get("test")

        assert "closed database" in str(exc_info.value).lower()

    def test_set_after_close_error_message(self, cache: MethodIdCache) -> None:
        """Test that appropriate error is raised when setting after close."""
        cache.close()

        with pytest.raises(sqlite3.ProgrammingError) as exc_info:
            cache.set("test", "[]")

        assert "closed database" in str(exc_info.value).lower()


# --- Integration Tests ---


class TestIntegration:
    """Integration tests combining multiple operations."""

    def test_full_lifecycle(self, temp_db_path: str, sample_method_ids: List[MethodID]) -> None:
        """Test full lifecycle of cache operations."""
        cache = MethodIdCache(temp_db_path)

        # Initially empty
        assert cache.get_all() == []
        assert cache.get("nonexistent") is None

        # Add single entry
        cache.set("entry1", json.dumps(sample_method_ids), "First entry")
        assert len(cache.get_all()) == 1
        assert cache.get("entry1") == sample_method_ids

        # Add batch entries
        batch_responses = [
            ("entry2", "[]", "Second entry"),
            ("entry3", json.dumps([sample_method_ids[0]]), "Third entry"),
        ]
        cache.set_all(batch_responses)

        all_entries = cache.get_all()
        assert len(all_entries) == 3

        # Update existing entry
        cache.set("entry1", "[]", "Updated first entry")
        assert cache.get("entry1") == []

        # Verify all operations
        final_entries = cache.get_all()
        assert len(final_entries) == 3

        cache.close()

    def test_large_dataset(self, cache: MethodIdCache) -> None:
        """Test cache with a large number of entries."""
        # Generate large dataset
        responses = []
        for i in range(1000):
            method_ids = [
                {"module_name": f"com.example.module{i}", "class_name": f"Class{i}", "method_name": f"method{i}"}
            ]
            responses.append((f"id_{i}", json.dumps(method_ids), f"Description {i}"))

        # Set all at once
        cache.set_all(responses)

        # Verify count
        all_entries = cache.get_all()
        assert len(all_entries) == 1000

        # Verify specific entries
        result_500 = cache.get("id_500")
        assert result_500 is not None
        assert result_500[0]["class_name"] == "Class500"

        cache.close()

    def test_mixed_operations(self, cache: MethodIdCache) -> None:
        """Test mixing single and batch operations."""
        # Start with batch
        cache.set_all([("batch1", "[]", "Batch entry 1"), ("batch2", "[]", "Batch entry 2")])

        # Add single entries
        cache.set("single1", "[]", "Single entry 1")
        cache.set("single2", "[]", "Single entry 2")

        # Update with batch (including existing entries)
        cache.set_all([("batch1", "[]", "Updated batch entry 1"), ("batch3", "[]", "New batch entry 3")])

        # Final verification
        all_entries = cache.get_all()
        assert len(all_entries) == 5  # batch1, batch2, single1, single2, batch3

        # Verify specific updates
        results_dict = {entry[0]: entry[2] for entry in all_entries}
        assert results_dict["batch1"] == "Updated batch entry 1"
        assert results_dict["single1"] == "Single entry 1"

        cache.close()


# --- Performance Tests ---


class TestPerformance:
    """Basic performance-related tests."""

    def test_batch_vs_individual_operations(self, cache: MethodIdCache) -> None:
        """Test that batch operations work correctly (not necessarily faster, but functionally equivalent)."""
        # Prepare data
        individual_data = [(f"ind_{i}", "[]", f"Individual {i}") for i in range(100)]
        batch_data = [(f"batch_{i}", "[]", f"Batch {i}") for i in range(100)]

        # Individual operations
        for id_val, method_id, description in individual_data:
            cache.set(id_val, method_id, description)

        # Batch operation
        cache.set_all(batch_data)

        # Verify both sets exist
        all_entries = cache.get_all()
        assert len(all_entries) == 200

        # Verify we can retrieve from both sets
        assert cache.get("ind_50") == []
        assert cache.get("batch_50") == []

        cache.close()
