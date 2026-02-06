# scripts/download_dataset.py

import os
import requests
from tqdm import tqdm
import zipfile

# CICIDS 2017 CSV dosyaları (Google Drive veya doğrudan link)
# Not: UNB sitesinden manuel indirmek gerekebilir

DATASET_URLS = {
    # Kaggle mirror daha kolay olabilir
    'kaggle': 'https://www.kaggle.com/datasets/ciaboredataset/cicids2017'
}


def download_from_kaggle():
    """
    Kaggle'dan indir (API key gerekli)

    Önce:
    1. kaggle.com'da hesap aç
    2. Account > API > Create New Token
    3. ~/.kaggle/kaggle.json'a koy
    """
    import kaggle

    print("📥 Downloading CICIDS2017 from Kaggle...")
    kaggle.api.dataset_download_files(
        'ciaboredataset/cicids2017',
        path='data/raw',
        unzip=True
    )
    print("✅ Download complete!")


def check_dataset():
    """İndirilen dosyaları kontrol et"""
    required_files = [
        'Monday-WorkingHours.pcap_ISCX.csv',
        'Tuesday-WorkingHours.pcap_ISCX.csv',
        'Wednesday-workingHours.pcap_ISCX.csv',
    ]

    for f in required_files:
        path = f'data/raw/{f}'
        if os.path.exists(path):
            size = os.path.getsize(path) / (1024 * 1024)
            print(f"✅ {f}: {size:.1f} MB")
        else:
            print(f"❌ {f}: NOT FOUND")


if __name__ == '__main__':
    os.makedirs('data/raw', exist_ok=True)
    download_from_kaggle()
    check_dataset()
