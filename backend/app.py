from pathlib import Path
from flask import Flask, jsonify
from flask_cors import CORS

from config import Config
from models import db
from routes.analysis_routes import analysis_bp
from routes.assistant_routes import assistant_bp
from routes.auth_routes import auth_bp
from routes.evidence_routes import evidence_bp
from routes.investigation_routes import investigation_bp
from routes.report_routes import report_bp


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    Path(app.config['UPLOAD_FOLDER']).mkdir(parents=True, exist_ok=True)
    Path(app.config['REPORTS_FOLDER']).mkdir(parents=True, exist_ok=True)

    CORS(app, resources={r'/api/*': {'origins': app.config['CORS_ORIGINS']}})
    db.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(investigation_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(analysis_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(assistant_bp)

    @app.route('/api/health', methods=['GET'])
    def health():
        return jsonify({'status': 'ok', 'service': 'CyberTrace API'}), 200

    @app.errorhandler(413)
    def file_too_large(_err):
        return jsonify({
            'error': f'File exceeds the {app.config["MAX_UPLOAD_MB"]} MB upload size limit.'
        }), 413

    with app.app_context():
        db.create_all()

    return app


app = create_app()

if __name__ == '__main__':
    import os
    port = int(os.getenv('PORT', os.getenv('FLASK_PORT', '5000')))
    debug = os.getenv('FLASK_ENV', 'development') == 'development'
    app.run(host='0.0.0.0', port=port, debug=debug)
