def create_rule(selected_rows, condition_type, n_val=1):
    rule = "rule ML_Generated_Signature\n{\n"
    rule += "    meta:\n"
    rule += "        author = \"ML-YARA Analyzer\"\n"
    rule += "        description = \"Detection based on ML string scoring and PE behavior\"\n\n"
    rule += "    strings:\n"
    for i, row in enumerate(selected_rows):
        s = row['string'].replace('\\', '\\\\').replace('"', '\\"')
        rule += f'        $s{i} = "{s}" nocase wide ascii\n'
    rule += "\n    condition:\n"
    rule += "        uint16(0) == 0x5A4D and\n"
    if condition_type == "all of them": rule += "        all of ($s*)\n"
    elif condition_type == "any of them": rule += "        any of ($s*)\n"
    else: rule += f"        {n_val} of ($s*)\n"
    rule += "}"
    return rule