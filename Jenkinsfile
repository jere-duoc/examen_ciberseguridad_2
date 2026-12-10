pipeline {
    agent any

    triggers {
        pollSCM('H/2 * * * *')   // CI: revisa el repo cada ~2 min (requiere que el job use Git)
        cron('H 7 * * 1-5')      // auditoría diaria, aunque nadie toque el código
    }

    parameters {
        booleanParam(name: 'KEEP_APP_RUNNING', defaultValue: true,
            description: 'Dejar la app corriendo al terminar para que Prometheus/Grafana la sigan monitoreando')
    }

    environment {
        PIPENV_YES = '1'
        PIPENV_NOSPIN = '1'
        PIPENV_VERBOSITY = '-1'
        APP_URL = 'http://localhost:5000'
    }

    stages {
        stage('Build') {
            steps {
                sh '''
                    mkdir -p reports
                    # Si el Pipfile cambió (p. ej. se agregó prometheus-flask-exporter) se regenera el lock
                    # y queda registrado en reports/ para trazabilidad.
                    if ! pipenv verify; then
                        echo "Pipfile.lock desactualizado: regenerando" | tee reports/lock-regenerado.txt
                        pipenv lock
                        cp Pipfile.lock reports/Pipfile.lock.regenerado
                    fi
                    pipenv sync --dev
                '''
            }
        }

        stage('Test') {
            steps {
                sh 'pipenv run python -m pytest -q --junitxml=reports/junit.xml'
            }
            post {
                always { junit 'reports/junit.xml' }
            }
        }

        stage('Analyze · SAST') {
            steps {
                catchError(buildResult: 'FAILURE', stageResult: 'FAILURE') {
                    sh '''
                        # Reporte legible + JSON para el informe; falla si hay hallazgos medios/altos
                        bandit -r . -x ./test_app.py,./_original,./.github,./.venv -f html -o reports/bandit.html || true
                        bandit -r . -x ./test_app.py,./_original,./.github,./.venv -f json -o reports/bandit.json || true
                        bandit -r . -ll -x ./test_app.py,./_original,./.github,./.venv
                    '''
                }
            }
        }

        stage('Dependency Management') {
            steps {
                catchError(buildResult: 'FAILURE', stageResult: 'FAILURE') {
                    sh '''
                        pipenv graph > reports/arbol-dependencias.txt
                        pipenv run pip list --outdated > reports/desactualizadas.txt
                        pipenv requirements --hash > reports/lock-requirements.txt
                        pip-audit -r reports/lock-requirements.txt --require-hashes --disable-pip \
                            -f markdown -o reports/pip-audit.md || { cat reports/pip-audit.md; exit 1; }
                    '''
                }
            }
        }

        stage('Deploy (staging)') {
            steps {
                sh '''
                    # Detener una instancia previa (si quedó corriendo de un build anterior)
                    pkill -f "app.py" || true
                    sleep 1
                    # Base de datos limpia en cada despliegue
                    rm -f example.db security_events.log
                    "$(pipenv --py)" create_db.py
                    # dontKillMe: que Jenkins no mate la app al terminar este paso
                    JENKINS_NODE_COOKIE=dontKillMe nohup "$(pipenv --py)" app.py > reports/app.log 2>&1 &
                    echo $! > app.pid
                    sleep 4
                    curl -fsS $APP_URL/health
                '''
            }
        }

        stage('Monitoring · baseline') {
            steps {
                sh '''
                    # Verifica que la app expone métricas para Prometheus y guarda una línea base
                    curl -fsS $APP_URL/metrics > reports/metrics-antes-dast.txt
                    grep -E "^(flask_http_request_total|securedev_)" reports/metrics-antes-dast.txt || true
                '''
            }
        }

        stage('Security Test · DAST') {
            steps {
                script {
                    def rc = sh(script: 'zap.sh -cmd -port 8090 -autorun "$WORKSPACE/zap.yaml"', returnStatus: true)
                    if (rc == 1) { error('ZAP encontró hallazgos de riesgo ALTO') }
                    if (rc == 2) { unstable('ZAP encontró hallazgos de riesgo MEDIO') }
                }
            }
        }
    }

    post {
        always {
            sh '''
                # Evidencia de monitoreo después del ataque simulado (DAST)
                curl -fsS $APP_URL/metrics > reports/metrics-despues-dast.txt 2>/dev/null || true
                grep -E "^(flask_http_request_total|securedev_)" reports/metrics-despues-dast.txt > reports/metrics-resumen.txt 2>/dev/null || true
                cp security_events.log reports/ 2>/dev/null || true
            '''
            script {
                if (!params.KEEP_APP_RUNNING) {
                    sh 'if [ -f app.pid ]; then kill "$(cat app.pid)" || true; rm -f app.pid; fi'
                } else {
                    echo "App sigue corriendo en :5000 para Prometheus/Grafana (KEEP_APP_RUNNING=true)"
                }
            }
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
        failure  { echo "🔴 ALERTA: ${env.JOB_NAME} #${env.BUILD_NUMBER} bloqueado por seguridad: ${env.BUILD_URL}" }
        unstable { echo "🟡 AVISO: ${env.JOB_NAME} #${env.BUILD_NUMBER} con hallazgos medios: ${env.BUILD_URL}" }
        success  { echo "🟢 ${env.JOB_NAME} #${env.BUILD_NUMBER} listo para producción" }
    }
}
