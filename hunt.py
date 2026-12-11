import pandas as pd
import json

print("=== НАЧАЛО АНАЛИЗА ЛОГОВ БЕЗОПАСНОСТИ ===")

# 1. Загрузка данных
with open('botsv1.json', 'r', encoding='utf-8') as f:
    data = json.load(f)

records = [item['result'] for item in data if 'result' in item]
df = pd.json_normalize(records)

print(f"[*] Всего загружено событий: {len(df)}")

# ИСПРАВЛЕНИЕ: Убираем пустые значения (NaN) и приводим к строке
if 'host' in df.columns:
    hosts = df['host'].dropna().astype(str).unique()
    print(f"[*] Уникальные хосты, откуда пришли логи: {', '.join(hosts)}")
print("-" * 50)

# 2. Поиск негативных событий (Хантинг)

print("\n[1] ПОИСК ПОДОЗРИТЕЛЬНЫХ ПРОЦЕССОВ")
suspicious_keywords = ['cmd.exe', 'powershell.exe', 'wmic.exe', 'temp', 'appdata']
process_events = df[df['EventCode'] == '4688'].copy()

if 'New_Process_Name' in process_events.columns:
    # Убираем пустые значения перед поиском
    mask = process_events['New_Process_Name'].astype(str).str.contains('|'.join(suspicious_keywords), na=False, case=False)
    found_processes = process_events[mask]

    if not found_processes.empty:
        print("[!] ВНИМАНИЕ! Найдены подозрительные процессы:")
        for index, row in found_processes.iterrows():
            print(f"    - Хост: {row['host']} | Процесс: {row['New_Process_Name']} | Пользователь: {row.get('Account_Name', 'N/A')}")
    else:
        print("[OK] Подозрительных процессов (cmd, powershell, temp) не найдено.")
else:
    print("[-] В данных нет информации о названиях процессов.")

print("\n[2] ПОИСК АНОМАЛЬНЫХ ВХОДОВ В СИСТЕМУ")
logon_events = df[df['EventCode'] == '4624']
if 'Source_Network_Address' in logon_events.columns:
    print("    Успешные входы совершались со следующих адресов:")
    # Убираем пустые значения и выводим статистику
    print(logon_events['Source_Network_Address'].dropna().astype(str).value_counts().to_string())
else:
    print("    Данные о сетевых адресах входа отсутствуют в этом фрагменте.")

print("\n[3] ПОИСК ПОПЫТОК ПОВЫШЕНИЯ ПРИВИЛЕГИЙ")
priv_events = df[df['EventCode'] == '4703']
if not priv_events.empty:
    print(f"[!] Зафиксировано {len(priv_events)} событий изменения прав (EventCode 4703).")
    print("    Это могут быть легитимные действия системы (например, TiWorker.exe), но требуют проверки.")
else:
    print("[OK] Попыток изменения прав не зафиксировано.")

print("\n=== АНАЛИЗ ЗАВЕРШЕН ===")
