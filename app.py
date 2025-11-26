from flask import Flask, render_template, request, jsonify
import cv2
import numpy as np
from PIL import Image
import io
import re
import urllib.parse
from datetime import datetime

app = Flask(__name__)

print("🚀 Starting QR Code Security Scanner...")

class QRCodeValidator:
    def __init__(self):
        self.suspicious_domains = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
        self.qr_detector = cv2.QRCodeDetector()
    
    def scan_image(self, image):
        """Scan QR code from image"""
        try:
            # Convert to OpenCV format
            opencv_image = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
            
            # Detect QR code
            data, bbox, _ = self.qr_detector.detectAndDecode(opencv_image)
            
            if data and data.strip():
                return self.analyze_qr_code(data)
            return None
        except Exception as e:
            print(f"Scan error: {e}")
            return None
    
    def analyze_qr_code(self, qr_data):
        """Analyze QR code content"""
        analysis = {
            'data': qr_data,
            'is_suspicious': False,
            'warnings': [],
            'confidence': 'high',
            'type': self.detect_content_type(qr_data),
            'risk_score': 0
        }
        
        # URL analysis
        if analysis['type'] == 'url':
            url_analysis = self.analyze_url(qr_data)
            analysis['warnings'].extend(url_analysis['warnings'])
            analysis['risk_score'] += url_analysis['risk_score']
        
        # Content analysis
        content_analysis = self.analyze_content(qr_data)
        analysis['warnings'].extend(content_analysis['warnings'])
        analysis['risk_score'] += content_analysis['risk_score']
        
        # Determine suspicion
        if analysis['risk_score'] >= 3:
            analysis['is_suspicious'] = True
            analysis['confidence'] = 'low'
        elif analysis['risk_score'] >= 1:
            analysis['confidence'] = 'medium'
        
        return analysis
    
    def detect_content_type(self, data):
        data_lower = data.lower()
        if data_lower.startswith(('http://', 'https://')):
            return 'url'
        elif data_lower.startswith('tel:'):
            return 'phone'
        elif data_lower.startswith('mailto:'):
            return 'email'
        elif data_lower.startswith('wifi:'):
            return 'wifi'
        else:
            return 'text'
    
    def analyze_url(self, url):
        warnings = []
        risk_score = 0
        
        try:
            domain = urllib.parse.urlparse(url).netloc.lower()
            
            # Check shorteners
            for short_domain in self.suspicious_domains:
                if short_domain in domain:
                    warnings.append(f"URL shortener: {short_domain}")
                    risk_score += 2
                    break
            
            # Check HTTP
            if url.startswith('http://'):
                warnings.append("Uses HTTP (insecure)")
                risk_score += 1
            
            # Check IP addresses
            if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
                warnings.append("Contains IP address")
                risk_score += 2
                
        except Exception as e:
            warnings.append(f"URL analysis error: {e}")
        
        return {'warnings': warnings, 'risk_score': risk_score}
    
    def analyze_content(self, data):
        warnings = []
        risk_score = 0
        data_lower = data.lower()
        
        # Check suspicious keywords
        suspicious_words = ['login', 'password', 'verify', 'bank', 'account', 'secure']
        found_words = [word for word in suspicious_words if word in data_lower]
        if found_words:
            warnings.append(f"Suspicious keywords: {', '.join(found_words)}")
            risk_score += 1
        
        # Check executables
        if data_lower.startswith('http'):
            executables = ['.exe', '.zip', '.rar', '.js', '.bat']
            for ext in executables:
                if ext in data_lower:
                    warnings.append(f"Executable file: {ext}")
                    risk_score += 2
                    break
        
        return {'warnings': warnings, 'risk_score': risk_score}

# Initialize validator
validator = QRCodeValidator()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/health')
def health():
    return jsonify({"status": "OK", "message": "Server is running"})

@app.route('/scan', methods=['POST'])
def scan_qr():
    try:
        # Check if file was uploaded
        if 'file' not in request.files:
            return jsonify({'success': False, 'error': 'No file uploaded'})
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'success': False, 'error': 'No file selected'})
        
        # Check file extension
        if not allowed_file(file.filename):
            return jsonify({'success': False, 'error': 'Invalid file type. Use PNG, JPG, JPEG'})
        
        # Read image
        image_data = file.read()
        image = Image.open(io.BytesIO(image_data))
        
        # Scan for QR code
        result = validator.scan_image(image)
        
        if result:
            return jsonify({'success': True, 'result': result})
        else:
            return jsonify({'success': False, 'error': 'No QR code found in the image'})
            
    except Exception as e:
        return jsonify({'success': False, 'error': f'Scan failed: {str(e)}'})

@app.route('/test-scan')
def test_scan():
    """Test endpoint that always returns valid data"""
    test_result = {
        'data': 'https://www.google.com',
        'is_suspicious': False,
        'warnings': [],
        'confidence': 'high',
        'type': 'url',
        'risk_score': 0
    }
    return jsonify({'success': True, 'result': test_result})

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in {'png', 'jpg', 'jpeg', 'gif', 'bmp'}

if __name__ == '__main__':
    print("✅ Server ready! Open: http://localhost:5000")
    print("✅ Health check: http://localhost:5000/health")
    print("✅ Test scan: http://localhost:5000/test-scan")
    app.run(debug=True, host='0.0.0.0', port=5000)