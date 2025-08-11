def convert_csv_boolean(value: bool | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, str) and (value.lower() == "true" or value.lower() == "false"):
        return value.upper()
    return None
