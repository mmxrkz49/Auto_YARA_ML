import pefile
import hashlib
import math
import re
import pandas as pd
import numpy as np
import joblib
import os

# รายชื่อ API แยกตามพฤติกรรม
API_BEHAVIORS = {
    "VirtualAlloc": "Injection", "VirtualAllocEx": "Injection", "WriteProcessMemory": "Injection",
    "CreateRemoteThread": "Injection", "NtWriteVirtualMemory": "Injection", "SetThreadContext": "Injection",
    "QueueUserAPC": "Injection", "ResumeThread": "Injection", "OpenProcess": "Injection",
    "InternetOpen": "Network", "InternetOpenUrl": "Network", "HttpSendRequest": "Network",
    "WSAStartup": "Network", "socket": "Network", "gethostbyname": "Network", "FtpPutFile": "Network",
    "InternetReadFile": "Network", "HttpOpenRequest": "Network",
    "IsDebuggerPresent": "Evasion", "CheckRemoteDebuggerPresent": "Evasion", "Sleep": "Evasion",
    "OutputDebugStringA": "Evasion", "GetTickCount": "Evasion", "FindWindowA": "Evasion",
    "GetAsyncKeyState": "Spying", "GetClipboardData": "Spying", "SetWindowsHookEx": "Spying",
    "CryptUnprotectData": "Spying", "GetForegroundWindow": "Spying",
    "RegSetValueEx": "Persistence", "RegCreateKeyEx": "Persistence", "CreateService": "Persistence",
    "WinExec": "Execution", "ShellExecute": "Execution", "CreateProcess": "Execution",
    "LoadLibraryA": "Dynamic-Load", "GetProcAddress": "Dynamic-Load"
}

SUSPICIOUS = set(API_BEHAVIORS.keys())
NET_PATTERNS = ["http://","https://","ftp://",".onion",".ru/",".cn/",".xyz",".top"]
PATH_PATTERNS = ["c:\\users","appdata","temp\\","system32","programdata","\\startup","/tmp/"]
CMD_PATTERNS = ["cmd.exe","powershell","pwsh","wmic","bitsadmin","certutil","curl","wget","mshta","rundll32","regsvr32","schtasks","taskkill","sc ","net user","net localgroup","whoami","vssadmin","bcdedit"]
REG_PATTERNS = ["hkey","hkcu","hklm","hkcr","hku","software\\","system\\currentcontrolset","run\\","runonce\\","services\\"]

class StaticAnalyzer:
    def __init__(self, model_path):
        try:
            self.model = joblib.load(model_path)
        except:
            self.model = None

    def entropy(self, data):
        if not data: return 0
        if isinstance(data, str): data = data.encode()
        p = [data.count(c)/len(data) for c in set(data)]
        return -sum(x * math.log2(x) for x in p)

    def is_obfuscated_string(self, s):
        if len(s) < 8: return False
        vowels = len(re.findall(r'[aeiouAEIOU]', s))
        vowel_ratio = vowels / len(s)
        char_counts = {}
        for char in s: char_counts[char] = char_counts.get(char, 0) + 1
        ic_sum = sum(n * (n - 1) for n in char_counts.values())
        ic = ic_sum / (len(s) * (len(s) - 1)) if len(s) > 1 else 0
        alpha_ratio = sum(c.isalpha() for c in s) / len(s)
        if vowel_ratio < 0.1: return True
        if alpha_ratio < 0.5 and ic < 0.03: return True
        if (len(set(s)) / len(s)) > 0.8 and len(s) > 12: return True
        return False

    def check_section_anomalies(self, pe):
        """ ตรวจหาความผิดปกติของขนาด Section (Virtual vs Raw) """
        anomalies = []
        is_packed_logic = False
        for section in pe.sections:
            s_name = section.Name.decode().strip('\x00')
            v_size = section.Misc_VirtualSize
            r_size = section.SizeOfRawData
            # ถ้า Raw Size เป็น 0 แต่มีพื้นที่ใน Memory (Virtual Size > 0)
            if r_size == 0 and v_size > 0:
                anomalies.append(f"Section {s_name} is empty on disk but exists in memory.")
                is_packed_logic = True
            # ถ้าขนาดใน Memory ใหญ่กว่าขนาดจริงบนดิสก์เกิน 5 เท่า
            elif r_size > 0 and v_size > (r_size * 5):
                anomalies.append(f"Section {s_name} expands significantly (x5) in memory.")
                is_packed_logic = True
        return is_packed_logic, anomalies

    def analyze_file(self, path):
        pe = pefile.PE(path)
        file_size = os.path.getsize(path)
        with open(path, "rb") as f: data = f.read()

        hashes = {'md5': hashlib.md5(data).hexdigest(), 
                  'sha256': hashlib.sha256(data).hexdigest(), 
                  'file_name': os.path.basename(path),
                  'size': file_size}

        sections_info = []
        is_packed_entropy = False
        for section in pe.sections:
            s_name = section.Name.decode().strip('\x00')
            s_ent = section.get_entropy()
            v_size = int(section.Misc_VirtualSize)
            r_size = int(section.SizeOfRawData)
            sections_info.append({'name': s_name, 'entropy': s_ent, 'v_size': v_size, 'r_size': r_size})
            if s_ent > 7.4: is_packed_entropy = True

        is_packed_size, anomalies = self.check_section_anomalies(pe)
        
        imports = []
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name: imports.append(imp.name.decode(errors="ignore"))

        pattern = re.compile(rb"[\x20-\x7E]{6,}")
        found_bytes = pattern.findall(data)
        raw_strings = list(set([s.decode(errors="ignore") for s in found_bytes]))
        
        obfus_count = sum(1 for s in raw_strings if self.is_obfuscated_string(s))
        is_obfuscated = (obfus_count / len(raw_strings)) > 0.35 if raw_strings else False

        rows = []
        has_susp_imp = int(any(i in SUSPICIOUS for i in imports))
        for s in raw_strings:
            l = len(s)
            if l < 6 or (sum(c.isalpha() for c in s)/l) < 0.3: continue
            rows.append({
                "string": s, "length": l, "entropy": self.entropy(s),
                "alphabet_ratio": sum(c.isalpha() for c in s) / l,
                "digit_ratio": sum(c.isdigit() for c in s) / l,
                "special_char_ratio": sum(not c.isalnum() for c in s) / l,
                "is_url": int(any(p in s.lower() for p in NET_PATTERNS)),
                "is_path": int(any(p in s.lower() for p in PATH_PATTERNS)),
                "is_registry": int(any(p in s.lower() for p in REG_PATTERNS)),
                "is_cmd": int(any(p in s.lower() for p in CMD_PATTERNS)),
                "mean_section_entropy": np.mean([s['entropy'] for s in sections_info]) if sections_info else 0,
                "num_sections": len(pe.sections),
                "has_suspicious_import": has_susp_imp
            })

        if rows and self.model:
            df = pd.DataFrame(rows)
            feature_order = ["length", "entropy", "alphabet_ratio", "digit_ratio", "special_char_ratio", "is_url", "is_path", "is_registry", "is_cmd", "mean_section_entropy", "num_sections", "has_suspicious_import"]
            probs = self.model.predict_proba(df[feature_order])[:, 1]
            for i, p in enumerate(probs): rows[i]['score'] = round(float(p), 4)

        return {
            'hashes': hashes,
            'pe_info': {
                'sections': sections_info,
                'is_packed': is_packed_entropy or is_packed_size,
                'is_obfuscated': is_obfuscated,
                'anomalies': anomalies,
                'all_imports': imports
            },
            'scored_strings': sorted(rows, key=lambda x: x.get('score', 0), reverse=True)
        }