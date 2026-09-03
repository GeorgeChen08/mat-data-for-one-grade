import shutil, tempfile, moldflow, datetime, os, re, csv, subprocess
from pathlib import Path

# ================== 1. 硬编码模板信息 ==================

str_names_parameters = "Material ID,Family abbreviation,Family name,Trade name,Manufacturer,Filler type,Filler percentage,Second filler type,Second filler percentage,Confidential,Mold surface temperature,Melt temperature,Min mold temperature,Max mold temperature,Min melt temperature,Max melt temperature,Absolute max melt temperature,Ejection temperature,Max shear stress,Max shear rate,Melt density,Solid density,n,Tau*,D1,D2,D3,A1,A2~,T_Trans[c],Visc_Index,Temperature[c],Load[kg],MFR[g/10min],Filling quality indicator,Packing quality indicator,Warpage quality indicator,C1,C2,b5,b6,b1m,b2m,b3m,b4m,b1s,b2s,b3s,b4s,b7,b8,b9,Date last modified,Date tested"
str_pid = "1991,1999,1992,1998,1997,,,,,3011,11108,11002,1808,1808,1800,1800,1801,1504,1804,1806,1000,1001,,,,,,,,1550,1328,1330,1330,1330,1933,1934,1935,,,,,,,,,,,,,,,,1898,1897"
str_value_prop = "0,Description,Description,Description,Description,,,,,Description,0,0,0,1,0,1,0,0,0,0,0,0,,,,,,,,0,Description,0,1,2,0,0,0,,,,,,,,,,,,,,,,Description,Description"

FIXED_COLS = [
    "Material ID", "Family abbreviation", "Family name", "Trade name",
    "Manufacturer", "Filler type", "Filler percentage",
    "Second filler type", "Second filler percentage", "Confidential",
    "Mold surface temperature", "Melt temperature",
    "Min mold temperature", "Max mold temperature",
    "Min melt temperature", "Max melt temperature",
    "Absolute max melt temperature", "Ejection temperature",
    "Max shear stress", "Max shear rate", "Melt density", "Solid density",
    "n", "Tau*", "D1", "D2", "D3", "A1", "A2~", "T_Trans[c]", "Visc_Index",
    "Temperature[c]", "Load[kg]", "MFR[g/10min]",
    "Filling quality indicator", "Packing quality indicator", "Warpage quality indicator",
    "C1", "C2", "b5", "b6", "b1m", "b2m", "b3m", "b4m",
    "b1s", "b2s", "b3s", "b4s", "b7", "b8", "b9",
    "Date last modified", "Date tested"
]

# 需要提取的固定列（PID 为空）
matdata = []

EXTRACT_FIXED = {
    "n", "Tau*", "D1", "D2", "D3", "A1", "A2~", "T_Trans[c]",
    "C1", "C2", "b5", "b6", "b1m", "b2m", "b3m", "b4m",
    "b1s", "b2s", "b3s", "b4s", "b7", "b8", "b9"
}

# 列名 -> 日志中可能的键（小写）映射
FIXED_MAP = {
    "n": ["n"],
    "tau*": ["taus", "tau*"],
    "d1": ["d1"],
    "d2": ["d2"],
    "d3": ["d3"],
    "a1": ["a1"],
    "a2~": ["a2t", "a2~"],
    "t_trans[c]": ["transition temperature", "t_trans[c]"],
    "c1": ["c1"],
    "c2": ["c2"],
    "b5": ["b5"],
    "b6": ["b6"],
    "b1m": ["b1m"],
    "b2m": ["b2m"],
    "b3m": ["b3m"],
    "b4m": ["b4m"],
    "b1s": ["b1s"],
    "b2s": ["b2s"],
    "b3s": ["b3s"],
    "b4s": ["b4s"],
    "b7": ["b7"],
    "b8": ["b8"],
    "b9": ["b9"],
}

def build_columns():
    cols = FIXED_COLS.copy()
    for i in range(1, 101):
        cols.append(f"Temperature {i}")
        cols.append(f"Specific heat {i}")
    for i in range(1, 101):
        cols.append(f"Temperature {i}")
        cols.append(f"Thermal conductivity {i}")
    return cols

COLUMNS = build_columns()

# ================== 2. 解析 log.txt ==================
def parse_log(log_path):
    with open(log_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    text = ''.join(lines)

    # ---- 通用正则提取所有 "键 = 数值" ----
    eq_pattern = re.compile(r'([\w\s\(\)\-\.:]+?)\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)')
    matches = eq_pattern.findall(text)
    eq_dict = {}
    for key, val in matches:
        key = key.strip().lower()
        try:
            val = float(val)
        except ValueError:
            pass
        eq_dict[key] = val

    # ---- 为所有可能缺失的参数单独提取（强制捕获） ----
    def extract_specific(keyword):
        pat = re.compile(rf'{keyword}\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)', re.IGNORECASE)
        m = pat.search(text)
        if m:
            return float(m.group(1))
        return None

    # 粘度参数
    eq_dict['n'] = extract_specific(r'\bn') or eq_dict.get('n')
    eq_dict['taus'] = extract_specific(r'TAUS') or eq_dict.get('taus')
    eq_dict['d1'] = extract_specific(r'\bD1\b') or eq_dict.get('d1')
    eq_dict['d2'] = extract_specific(r'\bD2\b') or eq_dict.get('d2')
    eq_dict['d3'] = extract_specific(r'\bD3\b') or eq_dict.get('d3')
    eq_dict['a1'] = extract_specific(r'\bA1\b') or eq_dict.get('a1')
    eq_dict['a2t'] = extract_specific(r'\bA2T\b') or eq_dict.get('a2t')
    eq_dict['transition temperature'] = extract_specific(r'Transition temperature') or eq_dict.get('transition temperature')

    # PVT 系数（全部单独提取）
    for k in ['b5','b6','b1m','b2m','b3m','b4m','b1s','b2s','b3s','b4s','b7','b8','b9']:
        eq_dict[k] = extract_specific(r'\b' + k + r'\b') or eq_dict.get(k)
    eq_dict['c1'] = extract_specific(r'\bC1\b') or eq_dict.get('c1')
    eq_dict['c2'] = extract_specific(r'\bC2\b') or eq_dict.get('c2')

    # ---- 提取比热表格（逐行解析，确保完整） ----
    def extract_table_data(lines, start_marker, stop_markers):
        """
        提取表格数据（多行温度-数值对），或处理单值常数（如 "Thermal conductivity = 0.2755"）。
        返回列表，每个元素为 (温度, 数值) 元组；
        若为单值则温度置为空字符串 ''。
        始终返回列表（即使未找到数据也返回空列表）。
        """
        data = []
        in_table = False

        for line in lines:
            if start_marker in line:
                # 检查当前行是否包含 "="，若是则视为单值常数，直接提取数值并返回
                eq_match = re.search(r'=\s*([\d.]+(?:[eE][+-]?\d+)?)', line)
                if eq_match:
                    try:
                        val = float(eq_match.group(1))
                        return [('', val)]  # 温度用空字符串，避免 None 解包问题
                    except ValueError:
                        pass
                # 否则进入表格解析模式
                in_table = True
                continue

            if in_table:
                # 停止条件：空行或遇到停止标记
                if not line.strip() or any(marker in line for marker in stop_markers):
                    break
                # 提取一行中的两个数字（温度，数值）
                nums = re.findall(r'[-+]?\d*\.?\d+(?:[eE][+-]?\d+)?', line)
                if len(nums) >= 2:
                    try:
                        t = float(nums[0]) - 273.15
                        v = float(nums[1])
                        data.append((t, v))
                    except ValueError:
                        continue
        return data  # 保证返回列表

    stop_markers = ['Thermal conductivity:', 'Viscosity model:', 'Mechanical properties', 'Transition temperature']
    cp_data = extract_table_data(lines, 'Specific heat:', stop_markers)
    tc_data = extract_table_data(lines, 'Thermal conductivity', stop_markers)

    return eq_dict, cp_data, tc_data



# ================== 3. 构建输出行 ==================
def build_row(eq_dict, cp_data, tc_data):
    row = []
    for col in FIXED_COLS:
        if col in EXTRACT_FIXED:
            key_lower = col.lower()
            possible = FIXED_MAP.get(key_lower, [key_lower])
            val = None
            for k in possible:
                if k in eq_dict:
                    val = eq_dict[k]
                    break
            row.append(val)
        else:
            row.append(None)

    # 比热部分：交替 Temperature i, Specific heat i
    for i in range(1, 101):
        if i <= len(cp_data):
            row.append(cp_data[i-1][0])
        else:
            row.append(None)
        if i <= len(cp_data):
            row.append(cp_data[i-1][1])
        else:
            row.append(None)

    # 导热部分：交替 Temperature i, Thermal conductivity i
    for i in range(1, 101):
        if i <= len(tc_data):
            row.append(tc_data[i-1][0])
        else:
            row.append(None)
        if i <= len(tc_data):
            row.append(tc_data[i-1][1])
        else:
            row.append(None)

    return row

# ================== 4. 主程序 ==================
def main():
    synergy = moldflow.synergy.Synergy()
    study = synergy.study_doc
    if study is None:
        msgbox = moldflow.MessageBox("No study opened for operation!", moldflow.MessageBoxType.ERROR,
                                     "CG Moldflow Material Data Extractor")
        msgbox.show()
        exit()
    else:
        mat_items_list = str_names_parameters.split(",")
        mat_pid_list = str_pid.split(",")
        mat_value_list = str_value_prop.split(",")
        mat_len = len(mat_items_list)

        # 先输出当前study的分析日志，然后删除结果。然后读取当前study的材料来源文件，拷贝到 User目录。
        temp_directory = tempfile.gettempdir()
        logfilename = temp_directory + "\\cg" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + ".log"
        if study.export_analysis_log(logfilename):
            eq_dict, cp_data, tc_data = parse_log(logfilename)
            row_data = build_row(eq_dict, cp_data, tc_data)
            #df = pd.DataFrame([row_data], columns=COLUMNS)

            # 下面代码从当前study的材料udb中提取参数
            ver_synergy = synergy.version
            dir_home = Path.home()
            dir_user_udb = dir_home.joinpath("Documents\\My AMI {} Projects\\udb".format(ver_synergy))
            # print(dir_user_udb)
            for root, dirs, files in os.walk(dir_user_udb, topdown=False):
                for name in files:
                    os.remove(os.path.join(root, name))  # 删除文件
                for name in dirs:
                    os.rmdir(os.path.join(root, name))  # 删除空子目录

            study.delete_results(0)  # 暂时还没找到不需要删除结果就能获取当前study材料信息的方法
            ms = synergy.material_selector
            mat_file = ms.get_material_file(0)
            shutil.copy2(mat_file, dir_user_udb)

            mat_finder = synergy.material_finder
            mat_finder.set_data_domain(moldflow.common.MaterialDatabase.THERMOPLASTIC, moldflow.common.MaterialDatabaseType.USER)
            mat = mat_finder.get_first_material()

            for i in range(mat_len):
                if mat_pid_list[i] != "":
                    if mat_value_list[i] != "Description":
                        mat_field_value = mat.get_field_values(int(mat_pid_list[i]))
                        if mat_field_value is not None:
                            matdata.insert(i, mat_field_value.val(int(mat_value_list[i])))
                        else:
                            matdata.insert(i, "")
                    else:
                        matdata.insert(i, mat.get_field_description(int(mat_pid_list[i])))
                else:
                    matdata.insert(i, "")

            #熔融指数的载荷，换算为Kg
            if matdata[32] != "":
                matdata[32] = int(matdata[32]) / 1000

            # 填料类型和含量需要单独处理，以减少每次循环中去判断是否含有一种以上填料
            filler_type = ""
            filler_percentage = ""
            second_filler_type = ""
            second_filler_percentage = ""

            confidential_filler = mat.get_field_description(3011)
            if confidential_filler != "":
                filler_type = confidential_filler
                matdata[9] = "Yes"
            else:
                filler_type = mat.get_field_description(3001)
                if filler_type != "":
                    filler_percentage_array = mat.get_field_values(3001)
                    filler_percentage = filler_percentage_array.val(0)
                    if "|" in filler_type:
                        second_filler_type = filler_type.split("|")
                        filler_type = second_filler_type[0]
                        second_filler_type = second_filler_type[1]
                        second_filler_percentage = filler_percentage_array.val(14)
            matdata[5:9] = [filler_type, filler_percentage, second_filler_type, second_filler_percentage]

            #合并
            final_row = row_data.copy()
            if 'matdata' in globals() and len(matdata) == len(FIXED_COLS):
                for i, user_val in enumerate(matdata):
                    if user_val is not None and str(user_val).strip() != '':
                        final_row[i] = user_val


            # 保存 CSV
            output_csv = temp_directory + "\\" + matdata[3] + '-' + datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + '.csv'
            #df.to_csv(output_csv, index=False, encoding='utf-8-sig')
            with open(output_csv, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow(COLUMNS)
                writer.writerow(final_row)
            #msgbox = moldflow.MessageBox("Data saved in {} .".format(output_csv), moldflow.MessageBoxType.INFO, "CG Moldflow Material Data Extractor")
            #msgbox.show()
            subprocess.run(f'explorer /select,"{output_csv}"')
            os.remove(logfilename)

        else:
            msgbox = moldflow.MessageBox("Log file saving failed, please check permission of Temp folder.",
                                         moldflow.MessageBoxType.ERROR, "CG Moldflow Material Data Extractor")
            msgbox.show()
            exit()

if __name__ == '__main__':
    main()