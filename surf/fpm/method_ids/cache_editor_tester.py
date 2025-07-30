#!/usr/bin/env python3

import tkinter as tk

from surf.fpm.method_ids.cache_editor import EditorController, EditorView, RecordModel
from surf.utils.typing import MethodID


def main() -> None:
    test_records = [
        (
            "test_id_1",
            [
                MethodID({"module_name": "com.example", "class_name": "TestClass", "method_name": "testMethod"}),
                MethodID({"module_name": "com.example", "class_name": "AnotherClass", "method_name": "anotherMethod"}),
            ],
            "# Test Description\n\nThis is a **test** description with `code` formatting."
            "\n\n## Features\n- Feature 1\n- Feature 2\n\n```python\ndef example():\n    return 'hello'\n```",
        ),
        (
            "test_id_2",
            [MethodID({"module_name": None, "class_name": "EmptyModule", "method_name": "someMethod"})],
            "## Another Test\n\nThis is *italic* text and **bold** text.\n\n### Code Example\n`inline code` example.",
        ),
        ("test_id_3", [], "Empty record with no methods."),
    ]

    root = tk.Tk()
    model = RecordModel(test_records)
    view = EditorView(root)
    controller = EditorController(model, view)

    corrected_records = controller.run()

    print(f"Test completed. {len(corrected_records)} records processed.")
    for i, (id, methods, desc) in enumerate(corrected_records):
        print(f"Record {i + 1}: {id} - {len(methods)} methods")
        for j, method in enumerate(methods):
            print(f"  Method {j + 1}:")
            for key, value in method.items():
                print(f"    {key}: {value}")


if __name__ == "__main__":
    main()
