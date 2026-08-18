/*
 * This file is part of the AbracaDABra project
 *
 * MIT License
 * Copyright (c) 2019-2026 Petr Kopecky
 */

#include "webserver.h"

#include "application.h"
#include "webdashboard.h"

#include <QHostAddress>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QTcpSocket>
#include <QUrl>
#include <QUrlQuery>
#include <QtEndian>

namespace
{
constexpr qsizetype MaxRequestSize = 16 * 1024;

const QByteArray indexHtml = R"HTML(<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>AbracaDABra Scanner</title>
  <style>
    :root{color-scheme:dark;--bg:#0b1118;--panel:#121c27;--line:#25384a;--text:#e8f0f7;--muted:#91a5b7;--accent:#38bdf8}
    *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px system-ui,sans-serif}
    main{max-width:1100px;margin:auto;padding:24px}.top{display:flex;gap:16px;align-items:center;justify-content:space-between;flex-wrap:wrap}
    h1{font-size:24px;margin:0}.status{color:var(--muted)}button{border:0;border-radius:8px;padding:10px 16px;background:var(--accent);color:#04202d;font-weight:700;cursor:pointer}
    button:disabled{opacity:.45;cursor:not-allowed}.card{margin-top:20px;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:auto}
    table{width:100%;border-collapse:collapse;white-space:nowrap}th,td{padding:11px 13px;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--muted);font-size:12px;text-transform:uppercase}
    tbody tr:last-child td{border:0}.empty{padding:32px;text-align:center;color:var(--muted)}.tii{color:#7dd3fc}
  </style>
</head>
<body><main>
  <div class="top"><div><h1>AbracaDABra Scanner</h1><div id="status" class="status">Connexion...</div></div><button id="toggle" disabled>Démarrer</button></div>
  <div class="card"><table><thead><tr><th>Heure</th><th>Bloc</th><th>Ensemble</th><th>UEID</th><th>SNR</th><th>Services</th><th>TII</th></tr></thead><tbody id="rows"></tbody></table><div id="empty" class="empty">Aucun mux scanné</div></div>
</main><script>
const statusEl=document.querySelector('#status'),toggle=document.querySelector('#toggle'),rows=document.querySelector('#rows'),empty=document.querySelector('#empty');
const channels={174928:'5A',176640:'5B',178352:'5C',180064:'5D',181936:'6A',183648:'6B',185360:'6C',187072:'6D',188928:'7A',190640:'7B',192352:'7C',194064:'7D',195936:'8A',197648:'8B',199360:'8C',201072:'8D',202928:'9A',204640:'9B',206352:'9C',208064:'9D',209936:'10A',211648:'10B',213360:'10C',215072:'10D',216928:'11A',218640:'11B',220352:'11C',222064:'11D',223936:'12A',225648:'12B',227360:'12C',229072:'12D',230784:'13A',232496:'13B',234208:'13C',235776:'13D',237488:'13E',239200:'13F'};
function esc(v){const d=document.createElement('div');d.textContent=v??'';return d.innerHTML}
function oneDecimal(v){const n=Number(v);return Number.isFinite(n)?n.toFixed(1):''}
async function refresh(){try{const r=await fetch('/api/scanner',{cache:'no-store'});if(!r.ok)throw Error(r.status);const d=await r.json();statusEl.textContent=d.scanning?`Scan en cours · ${d.channel||''} · ${d.progress}/${d.progressMax}`:'Scanner arrêté';toggle.textContent=d.scanning?'Arrêter':'Démarrer';toggle.disabled=!d.startStopEnabled||(!d.scanning&&!d.scanningEnabled);rows.innerHTML=(d.tx||[]).map(x=>`<tr><td>${esc(x.timestamp)}</td><td>${esc(channels[x.frequency]||x.frequency)}</td><td>${esc(x.label)}</td><td>${esc(x.ueid)}</td><td>${esc(oneDecimal(x.snr))} dB</td><td>${esc(x.numServices)}</td><td class="tii">${esc((x.tii||[]).filter(t=>Number(t.main)>=0&&Number(t.sub)>=0).map(t=>t.main+'-'+t.sub).join(', '))}</td></tr>`).join('');empty.hidden=!!(d.tx||[]).length}catch(e){statusEl.textContent='Serveur indisponible';toggle.disabled=true}}
toggle.onclick=async()=>{toggle.disabled=true;await fetch('/api/scanner/toggle',{method:'POST',headers:{'X-AbracaDABra-Request':'1'}});await refresh()};refresh();setInterval(refresh,2000);
</script></body></html>)HTML";
}

WebServer::WebServer(Application *application, QObject *scanner, bool lanEnabled, const QByteArray &password, QObject *parent)
    : QObject(parent), m_application(application), m_scanner(scanner), m_lanEnabled(lanEnabled), m_password(password)
{
    connect(&m_server, &QTcpServer::newConnection, this, &WebServer::acceptConnection);
    connect(m_application, &Application::webAudioPcm, this, &WebServer::streamPcm);
}

bool WebServer::start(quint16 port)
{
    return m_server.listen(m_lanEnabled ? QHostAddress::AnyIPv4 : QHostAddress::LocalHost, port);
}

QString WebServer::errorString() const
{
    return m_server.errorString();
}

void WebServer::acceptConnection()
{
    while (QTcpSocket *socket = m_server.nextPendingConnection())
    {
        socket->setProperty("request", QByteArray());
        connect(socket, &QTcpSocket::readyRead, this, [this, socket]() { readRequest(socket); });
        connect(socket, &QTcpSocket::disconnected, this, [this, socket]() {
            m_audioClients.remove(socket);
            socket->deleteLater();
        });
    }
}

void WebServer::readRequest(QTcpSocket *socket)
{
    QByteArray request = socket->property("request").toByteArray();
    request += socket->readAll();
    if (request.size() > MaxRequestSize)
    {
        sendResponse(socket, 413, "text/plain; charset=utf-8", "Request too large\n");
        return;
    }
    if (!request.contains("\r\n\r\n"))
    {
        socket->setProperty("request", request);
        return;
    }

    const QList<QByteArray> requestLine = request.left(request.indexOf("\r\n")).split(' ');
    if (requestLine.size() < 2)
    {
        sendResponse(socket, 400, "text/plain; charset=utf-8", "Bad request\n");
        return;
    }

    const QByteArray method = requestLine.at(0);
    const QUrl target = QUrl::fromEncoded(requestLine.at(1));
    const QByteArray path = target.path().toUtf8();
    const QUrlQuery query(target);
    const QByteArray lowerRequest = request.toLower();
    QByteArray host;
    for (const QByteArray &line : lowerRequest.split('\n'))
    {
        if (line.startsWith("host:"))
        {
            host = line.mid(5).trimmed().split(':').first();
            break;
        }
    }
    // Tailscale Serve terminates HTTPS locally and preserves its *.ts.net Host
    // header while proxying to this loopback-only listener.
    const bool tailscaleHost = host.endsWith(".ts.net") && host.size() > QByteArray(".ts.net").size();
    const bool trustedHost = m_lanEnabled ? !host.isEmpty() : (host == "localhost" || host == "127.0.0.1" || tailscaleHost);
    if (!trustedHost)
    {
        sendResponse(socket, 400, "text/plain; charset=utf-8", "Invalid host\n");
        return;
    }
    if (!isAuthorized(request))
    {
        sendResponse(socket, 401, "text/plain; charset=utf-8", "Authentication required\n",
                     "WWW-Authenticate: Basic realm=\"AbracaDABra Web\", charset=\"UTF-8\"\r\n");
        return;
    }
    const bool trustedAction = lowerRequest.contains("\r\nx-abracadabra-request: 1\r\n");
    if (method == "GET" && path == "/")
    {
        sendResponse(socket, 200, "text/html; charset=utf-8", webDashboardHtml);
    }
    else if (method == "GET" && path == "/api/scanner")
    {
        sendResponse(socket, 200, "application/json; charset=utf-8", scannerJson());
    }
    else if (method == "GET" && path == "/api/status")
    {
        sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
    }
    else if (method == "GET" && path == "/api/audio-levels")
    {
        sendResponse(socket, 200, "application/json; charset=utf-8",
                     QJsonDocument(m_application->webAudioLevels()).toJson(QJsonDocument::Compact));
    }
    else if (method == "GET" && path == "/api/audio-stream")
    {
        socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-abracadabra-pcm\r\n"
                      "Cache-Control: no-store, no-transform\r\nTransfer-Encoding: chunked\r\n"
                      "Connection: keep-alive\r\nX-Content-Type-Options: nosniff\r\n\r\n");
        m_audioClients.insert(socket);
    }
    else if (method == "GET" && path == "/api/slideshow")
    {
        const QByteArray png = m_application->webSlideshowPng();
        sendResponse(socket, png.isEmpty() ? 404 : 200, png.isEmpty() ? "text/plain; charset=utf-8" : "image/png", png);
    }
    else if (method == "POST" && path == "/api/scanner/toggle")
    {
        if (!trustedAction)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"missing request header\"}");
            return;
        }
        const bool isScanning = m_scanner->property("isScanning").toBool();
        const bool canToggle = m_scanner->property("isStartStopEnabled").toBool() && (isScanning || m_scanner->property("isScanningEnabled").toBool());
        if (canToggle)
        {
            QMetaObject::invokeMethod(m_scanner, "startStopAction", Qt::DirectConnection);
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
        else
        {
            sendResponse(socket, 409, "application/json; charset=utf-8", "{\"error\":\"scanner unavailable\"}");
        }
    }
    else if (method == "POST" && path == "/api/radio/tune")
    {
        bool ok = false;
        const uint32_t frequency = query.queryItemValue("frequency").toUInt(&ok);
        if (!trustedAction || !ok)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"invalid request\"}");
        }
        else if (m_scanner->property("isScanning").toBool() || !m_application->webTuneFrequency(frequency))
        {
            sendResponse(socket, 409, "application/json; charset=utf-8", "{\"error\":\"tuning unavailable\"}");
        }
        else
        {
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
    }
    else if (method == "POST" && path == "/api/radio/service")
    {
        bool ok = false;
        const uint64_t serviceId = query.queryItemValue("id").toULongLong(&ok);
        if (!trustedAction || !ok)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"invalid request\"}");
        }
        else if (m_scanner->property("isScanning").toBool() || !m_application->webSelectService(serviceId))
        {
            sendResponse(socket, 409, "application/json; charset=utf-8", "{\"error\":\"service unavailable\"}");
        }
        else
        {
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
    }
    else if (method == "POST" && path == "/api/radio/playback")
    {
        if (!trustedAction)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"invalid request\"}");
        }
        else if (m_scanner->property("isScanning").toBool() || !m_application->webTogglePlayback())
        {
            sendResponse(socket, 409, "application/json; charset=utf-8", "{\"error\":\"playback unavailable\"}");
        }
        else
        {
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
    }
    else if (method == "POST" && path == "/api/radio/mute")
    {
        if (!trustedAction)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"invalid request\"}");
        }
        else
        {
            m_application->webToggleMute();
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
    }
    else if (method == "POST" && path == "/api/radio/volume")
    {
        bool ok = false;
        const int volume = query.queryItemValue("value").toInt(&ok);
        if (!trustedAction || !ok || volume < 0 || volume > 100)
        {
            sendResponse(socket, 400, "application/json; charset=utf-8", "{\"error\":\"invalid request\"}");
        }
        else
        {
            m_application->webSetVolume(volume);
            sendResponse(socket, 200, "application/json; charset=utf-8", statusJson());
        }
    }
    else
    {
        sendResponse(socket, 404, "text/plain; charset=utf-8", "Not found\n");
    }
}

void WebServer::streamPcm(const QByteArray &data, int sampleRate, int numChannels)
{
    if (data.isEmpty() || sampleRate <= 0 || numChannels <= 0 || m_audioClients.isEmpty())
    {
        return;
    }

    QByteArray frame(12, Qt::Uninitialized);
    qToLittleEndian<quint32>(static_cast<quint32>(data.size()), frame.data());
    qToLittleEndian<quint32>(static_cast<quint32>(sampleRate), frame.data() + 4);
    qToLittleEndian<quint16>(static_cast<quint16>(numChannels), frame.data() + 8);
    qToLittleEndian<quint16>(16, frame.data() + 10);
    frame += data;
    const QByteArray chunk = QByteArray::number(frame.size(), 16) + "\r\n" + frame + "\r\n";

    const auto clients = m_audioClients;
    for (QTcpSocket *socket : clients)
    {
        if (socket->state() == QAbstractSocket::ConnectedState && socket->bytesToWrite() < 512 * 1024)
        {
            socket->write(chunk);
        }
    }
}

void WebServer::sendResponse(QTcpSocket *socket, int status, const QByteArray &contentType, const QByteArray &body, const QByteArray &extraHeaders)
{
    const QByteArray reason = status == 200   ? "OK"
                              : status == 400 ? "Bad Request"
                              : status == 401 ? "Unauthorized"
                              : status == 404 ? "Not Found"
                              : status == 409 ? "Conflict"
                                              : "Payload Too Large";
    QByteArray response = "HTTP/1.1 " + QByteArray::number(status) + ' ' + reason + "\r\n";
    response += "Content-Type: " + contentType + "\r\n";
    response += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    response += "Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n";
    response += "X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n";
    response += "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'\r\n";
    response += extraHeaders;
    response += "\r\n";
    socket->write(response + body);
    socket->disconnectFromHost();
}

bool WebServer::isAuthorized(const QByteArray &request) const
{
    if (!m_lanEnabled)
    {
        return true;
    }

    QByteArray authorization;
    for (const QByteArray &line : request.split('\n'))
    {
        if (line.toLower().startsWith("authorization:"))
        {
            authorization = line.mid(line.indexOf(':') + 1).trimmed();
            break;
        }
    }
    if (!authorization.toLower().startsWith("basic "))
    {
        return false;
    }

    const QByteArray supplied = QByteArray::fromBase64(authorization.mid(6).trimmed());
    const QByteArray expected = "abracadabra:" + m_password;
    if (supplied.size() != expected.size())
    {
        return false;
    }

    unsigned char difference = 0;
    for (qsizetype i = 0; i < supplied.size(); ++i)
    {
        difference |= static_cast<unsigned char>(supplied.at(i)) ^ static_cast<unsigned char>(expected.at(i));
    }
    return difference == 0;
}

QJsonObject WebServer::scannerSnapshotWithManualMuxes()
{
    QJsonObject snapshot;
    QMetaObject::invokeMethod(m_scanner, "webSnapshot", Qt::DirectConnection, Q_RETURN_ARG(QJsonObject, snapshot));

    const QJsonObject radio = m_application->webSnapshot();
    const quint32 frequency = static_cast<quint32>(radio.value("frequency").toInteger());
    const int signalQuality = radio.value("signalQuality").toInt();
    const QString ensemble = radio.value("ensemble").toString().trimmed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (property("manualCandidateFrequency").toUInt() != frequency)
    {
        setProperty("manualCandidateFrequency", frequency);
        setProperty("manualCandidateSince", now);
    }
    const bool frequencyIsStable = now - property("manualCandidateSince").toLongLong() >= 1500;
    if (!snapshot.value("scanning").toBool() && radio.value("playing").toBool() && frequency > 0 && frequencyIsStable && signalQuality > 0)
    {
        QString ueid = radio.value("ensembleId").toString();
        const bool hasEnsemble = !ueid.isEmpty() && ueid != QStringLiteral("0");
        if (ueid.size() > 6)
        {
            ueid = ueid.right(6);
        }
        QString snrText = radio.value("snr").toString();
        snrText = snrText.section(' ', 0, 0);

        QJsonObject mux = m_manualMuxes.value(frequency);
        mux["timestamp"] = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
        mux["frequency"] = static_cast<qint64>(frequency);
        if (hasEnsemble)
        {
            mux["label"] = ensemble;
            mux["ueid"] = ueid;
        }
        else if (mux.value("label").toString().isEmpty())
        {
            mux["label"] = QStringLiteral("Signal faible");
            mux["ueid"] = QString();
        }
        mux["snr"] = snrText.toDouble();
        if (hasEnsemble)
        {
            mux["numServices"] = radio.value("services").toArray().size();
        }
        else if (!mux.contains("numServices"))
        {
            mux["numServices"] = 0;
        }
        mux["tii"] = mux.value("tii").toArray();
        mux["manual"] = true;
        m_manualMuxes.insert(frequency, mux);
    }

    QJsonArray merged;
    for (const QJsonObject &mux : std::as_const(m_manualMuxes))
    {
        merged.append(mux);
    }
    const QJsonArray scanned = snapshot.value("tx").toArray();
    for (const QJsonValue &value : scanned)
    {
        const QJsonObject mux = value.toObject();
        const qint64 scannedFrequency = mux.value("frequency").toInteger();
        bool replaced = false;
        for (qsizetype index = 0; index < merged.size(); ++index)
        {
            if (merged.at(index).toObject().value("frequency").toInteger() == scannedFrequency)
            {
                merged[index] = mux;
                replaced = true;
                break;
            }
        }
        if (!replaced)
        {
            merged.append(mux);
        }
    }
    snapshot["tx"] = merged;
    return snapshot;
}

QByteArray WebServer::scannerJson()
{
    return QJsonDocument(scannerSnapshotWithManualMuxes()).toJson(QJsonDocument::Compact);
}

QByteArray WebServer::statusJson()
{
    const QJsonObject scanner = scannerSnapshotWithManualMuxes();
    const QJsonObject status{{"scanner", scanner}, {"radio", m_application->webSnapshot()}};
    return QJsonDocument(status).toJson(QJsonDocument::Compact);
}
