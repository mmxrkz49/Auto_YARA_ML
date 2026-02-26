import sys, os
from PyQt6.QtWidgets import *
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont
from analyzer import StaticAnalyzer, API_BEHAVIORS
from yara_builder import create_rule

BEHAVIOR_COLORS = {
    "Injection": "#ff4d4d", "Network": "#3498db", "Evasion": "#f1c40f",
    "Spying": "#9b59b6", "Persistence": "#e67e22", "Execution": "#2ecc71", "Dynamic-Load": "#1abc9c"
}

class MLYaraApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ML-YARA Analyzer Professional")
        self.setMinimumSize(1300, 850)
        base_path = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
        model_path = os.path.join(base_path, "model", "string_model.pkl")
        self.analyzer = StaticAnalyzer(model_path)
        self.current_results = None
        self.init_ui()

    def init_ui(self):
        main_layout = QVBoxLayout()
        up_btn = QPushButton("📁 Upload Malware Sample (.exe)")
        up_btn.setStyleSheet("height: 45px; background-color: #2c3e50; color: white; font-weight: bold; border-radius: 5px;")
        up_btn.clicked.connect(self.on_upload)
        main_layout.addWidget(up_btn)
        body = QHBoxLayout()
        self.info_area = QTextEdit()
        self.info_area.setReadOnly(True)
        self.info_area.setFixedWidth(520) 
        self.info_area.setStyleSheet("background-color: #1a1a1a; color: #ffffff; padding: 15px; font-size: 11px; border: 1px solid #333;")
        body.addWidget(self.info_area)
        self.tabs = QTabWidget()
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Select", "String", "Entropy", "Score", "Length"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet("alternate-background-color: #2d2d2d; background-color: #202020; color: white;")
        self.tabs.addTab(self.table, "🔍 Scored Strings")
        yara_tab = QWidget(); yara_l = QVBoxLayout()
        self.yara_text = QTextEdit(); self.yara_text.setFont(QFont("Consolas", 10))
        ctrl = QHBoxLayout(); self.cond_box = QComboBox(); self.cond_box.addItems(["any of them", "all of them", "N of them"])
        self.n_spin = QSpinBox(); self.n_spin.setRange(1, 100)
        gen_btn = QPushButton("Build Rule"); gen_btn.clicked.connect(self.on_generate)
        ctrl.addWidget(QLabel("Condition:")); ctrl.addWidget(self.cond_box); ctrl.addWidget(self.n_spin); ctrl.addWidget(gen_btn)
        yara_l.addLayout(ctrl); yara_l.addWidget(self.yara_text); yara_tab.setLayout(yara_l)
        self.tabs.addTab(yara_tab, "🛠 YARA Builder")
        body.addWidget(self.tabs)
        main_layout.addLayout(body); central = QWidget(); central.setLayout(main_layout); self.setCentralWidget(central)

    def on_upload(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select PE File", "", "Executables (*.exe)")
        if not path: return
        try:
            res = self.analyzer.analyze_file(path)
            self.current_results = res
            self.display_info(res)
            self.display_table(res['scored_strings'])
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Analysis failed: {str(e)}")

    def display_info(self, res):
        h, pe = res['hashes'], res['pe_info']
        html = f"<h2 style='color:#3498db;'>📄 File Metadata</h2><hr style='border: 0.5px solid #333;'>"
        
        # 1. ส่วนการแจ้งเตือนความผิดปกติ (Anomalies)
        if pe['is_packed']:
            html += "<div style='background-color:#c0392b; color:white; padding:8px; border-radius:3px;'>⚠️ <b>PACKED / ANOMALY DETECTED</b></div>"
        if pe['is_obfuscated']:
            html += "<div style='background-color:#d35400; color:white; padding:8px; border-radius:3px; margin-top:5px;'>⚠️ <b>OBFUSCATION LIKELY</b></div>"
        
        for aml in pe.get('anomalies', []):
            html += f"<div style='color:#ff7675; font-size:10px; margin-top:3px;'>• {aml}</div>"

        # 2. ส่วนข้อมูล Hashes (เพิ่ม SHA-1 และ SHA-256 กลับมา)
        html += f"<div style='margin-top:10px; line-height:1.5;'>"
        html += f"<b>Name:</b> {h['file_name']}<br>"
        html += f"<b>Size:</b> {h['size']:,} bytes<br>"
        html += f"<b>MD5:</b> <small style='color:#f1c40f'>{h['md5']}</small><br>"
        # ตรวจเช็คว่ามีค่าส่งมาจาก analyzer ไหม ถ้ามีให้แสดง
        if 'sha1' in h:
            html += f"<b>SHA-1:</b> <small style='color:#f1c40f'>{h['sha1']}</small><br>"
        html += f"<b>SHA-256:</b> <br><small style='color:#f1c40f'>{h['sha256']}</small>"
        html += f"</div><hr style='border: 0.5px solid #333;'>"

        # 3. ตาราง Sections Detail
        html += f"<h3 style='color:#3498db;'>📦 Sections Detail</h3>"
        html += "<table width='100%' style='border-collapse: collapse; font-size: 11px;'>"
        html += "<tr style='background-color:#2c3e50; color:white;'><td><b>Name</b></td><td align='right'><b>V.Size</b></td><td align='right'><b>Raw Size</b></td><td align='right'><b>Ent.</b></td></tr>"
        for s in pe['sections']:
            color = "#ff4d4d" if s['entropy'] > 7.2 else "#2ecc71"
            html += f"<tr><td>{s['name']}</td>"
            html += f"<td align='right'>{s['v_size']:,}</td>" 
            html += f"<td align='right'>{s['r_size']:,}</td>" 
            html += f"<td align='right' style='color:{color}'>{s['entropy']:.2f}</td></tr>"
        html += "</table><hr style='border: 0.5px solid #333;'>"
        html += f"<h3 style='color:#3498db;'>💉 Behavior-based Imports</h3>"
        all_imps = pe.get('all_imports', [])
        if all_imps:
            html += "<div style='font-family: Consolas; font-size: 11px;'>"
            susp_found = [i for i in all_imps if i in API_BEHAVIORS]
            norm_found = [i for i in all_imps if i not in API_BEHAVIORS]
            for imp in susp_found:
                b_type = API_BEHAVIORS[imp]
                html += f"• <span style='color:{BEHAVIOR_COLORS.get(b_type, '#e74c3c')}; font-weight:bold;'>[{b_type}] {imp}</span><br>"
            if susp_found: html += "<hr style='border: 0.1px solid #222;'>"
            for imp in norm_found[:15]: html += f"• <span style='color:#7f8c8d;'>{imp}</span><br>"
            html += "</div>"
        self.info_area.setHtml(html)

    def display_table(self, strings):
        self.table.setRowCount(0)
        for row in strings:
            idx = self.table.rowCount(); self.table.insertRow(idx)
            chk = QTableWidgetItem(); chk.setCheckState(Qt.CheckState.Unchecked)
            self.table.setItem(idx, 0, chk)
            self.table.setItem(idx, 1, QTableWidgetItem(row['string']))
            self.table.setItem(idx, 2, QTableWidgetItem(f"{row['entropy']:.2f}"))
            score_item = QTableWidgetItem(str(row['score']))
            if row['score'] > 0.8: score_item.setForeground(QColor("#ff4d4d"))
            self.table.setItem(idx, 3, score_item)
            self.table.setItem(idx, 4, QTableWidgetItem(str(row['length'])))

    def on_generate(self):
        if not self.current_results: return
        selected = [self.current_results['scored_strings'][i] for i in range(self.table.rowCount()) if self.table.item(i, 0).checkState() == Qt.CheckState.Checked]
        if selected: self.yara_text.setText(create_rule(selected, self.cond_box.currentText(), self.n_spin.value()))

if __name__ == "__main__":
    app = QApplication(sys.argv); window = MLYaraApp(); window.show(); sys.exit(app.exec())