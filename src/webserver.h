/*
 * This file is part of the AbracaDABra project
 *
 * MIT License
 * Copyright (c) 2019-2026 Petr Kopecky
 */

#ifndef WEBSERVER_H
#define WEBSERVER_H

#include <QObject>
#include <QJsonObject>
#include <QMap>
#include <QSet>
#include <QTcpServer>

class QTcpSocket;
class Application;

class WebServer : public QObject
{
    Q_OBJECT

public:
    explicit WebServer(Application *application, QObject *scanner, bool lanEnabled, const QByteArray &password, QObject *parent = nullptr);
    bool start(quint16 port);
    QString errorString() const;

private:
    void acceptConnection();
    void readRequest(QTcpSocket *socket);
    void sendResponse(QTcpSocket *socket, int status, const QByteArray &contentType, const QByteArray &body,
                      const QByteArray &extraHeaders = QByteArray());
    bool isAuthorized(const QByteArray &request) const;
    QJsonObject scannerSnapshotWithManualMuxes();
    QByteArray scannerJson();
    QByteArray statusJson();
    void streamPcm(const QByteArray &data, int sampleRate, int numChannels);

    QTcpServer m_server;
    Application *m_application;
    QObject *m_scanner;
    bool m_lanEnabled;
    QByteArray m_password;
    QMap<quint32, QJsonObject> m_manualMuxes;
    QSet<QTcpSocket *> m_audioClients;
};

#endif  // WEBSERVER_H
