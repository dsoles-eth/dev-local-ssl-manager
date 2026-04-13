import pytest
from unittest.mock import patch, mock_open, MagicMock, call
import status_viewer
import json

# Fixtures for test data
@pytest.fixture
def valid_cert_data():
    return {
        "subject": "CN=example.com, O=Test Inc",
        "issuer": "CN=Root CA",
        "expiry": "2030-01-01T00:00:00Z",
        "status": "valid"
    }

@pytest.fixture
def expired_cert_data():
    return {
        "subject": "CN=expired.com, O=Test Inc",
        "issuer": "CN=Root CA",
        "expiry": "2020-01-01T00:00:00Z",
        "status": "expired"
    }

@pytest.fixture
def invalid_cert_path():
    return "/nonexistent/path/to/cert.pem"

@pytest.fixture
def table_headers():
    return ["Certificate", "Issuer", "Expiry Date", "Status"]

# Test Suite: Certificate Info Retrieval
class TestGetCertificateInfo:

    @patch('status_viewer.open', new_callable=mock_open, read_data="-----BEGIN CERTIFICATE-----\nDATA\n-----END CERTIFICATE-----")
    @patch('status_viewer.parse_certificate', return_value={"subject": "example.com", "expiry": "2030-01-01", "status": "valid"})
    def test_get_certificate_info_success(self, mock_parse, mock_file):
        result = status_viewer.get_certificate_info("/mock/path/cert.pem")
        assert result["subject"] == "example.com"
        assert result["status"] == "valid"
        mock_file.assert_called_once_with("/mock/path/cert.pem", 'r')

    @patch('status_viewer.open', new_callable=mock_open)
    @patch('status_viewer.parse_certificate', side_effect=PermissionError("Permission denied"))
    def test_get_certificate_info_permission_error(self, mock_parse, mock_file):
        with pytest.raises(PermissionError) as exc_info:
            status_viewer.get_certificate_info("/restricted/path")
        assert str(exc_info.value) == "Permission denied"

    @patch('status_viewer.open', side_effect=FileNotFoundError("Cert not found"))
    @patch('status_viewer.parse_certificate')
    def test_get_certificate_info_file_not_found(self, mock_parse, mock_file):
        with pytest.raises(FileNotFoundError):
            status_viewer.get_certificate_info("/does/not/exist.pem")

# Test Suite: Online Certificate Verification
class TestVerifyCertIssuer:

    @patch('status_viewer.requests.get', return_value=MagicMock(status_code=200, json=lambda: {"verified": True, "issuer_valid": "yes"}))
    def test_verify_cert_issuer_success(self, mock_get):
        result = status_viewer.verify_cert_issuer("https://api.example.com/check")
        assert result["verified"] is True
        mock_get.assert_called_once_with("https://api.example.com/check", timeout=5)

    @patch('status_viewer.requests.get', return_value=MagicMock(status_code=404))
    def test_verify_cert_issuer_api_error(self, mock_get):
        result = status_viewer.verify_cert_issuer("https://api.example.com/invalid")
        assert result["verified"] is False
        assert "error" in result.lower()

    @patch('status