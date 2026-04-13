import logging
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Union
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.backends import default_backend