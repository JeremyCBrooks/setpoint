"""Check option names against the shipped schemas before expanding configuration."""
import re


def unique_options(pairs):
    """Reject duplicate JSON names before a later value can overwrite the first."""
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate option {name!r}")
        result[name] = value
    return result


def check_keys(document, schema, location):
    """Follow closed objects, arrays and local references. Value checks stay with the engine."""
    def visit(value, spec, path):
        if "$ref" in spec:
            spec = schema["$defs"][spec["$ref"].split("/")[-1]]
        if isinstance(value, list) and "items" in spec:
            for index, entry in enumerate(value):
                visit(entry, spec["items"], f"{path}[{index}]")
        if not isinstance(value, dict):
            return
        # Each condition variant has its own set of keys (test, all, any or not).
        if "oneOf" in spec and all("$ref" in branch for branch in spec["oneOf"]):
            choices = [schema["$defs"][branch["$ref"].split("/")[-1]] for branch in spec["oneOf"]]
            spec = next((branch for branch in choices if value.keys() & branch["properties"].keys()), spec)
        fields = spec.get("properties", {})
        for name, child in value.items():
            if any(re.search(pattern, name) for pattern in spec.get("patternProperties", {})):
                continue
            option = fields.get(name, spec.get("additionalProperties", True))
            if option is False:
                raise ValueError(f"{path}: unknown option {name!r}")
            if isinstance(option, dict):
                visit(child, option, f"{path}.{name}")

    visit(document, schema, location)
