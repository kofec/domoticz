#include "stdafx.h"
#include "TuyaLan.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <thread>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

namespace
{
constexpr uint32_t TUYA_PREFIX = 0x000055AA;
constexpr uint32_t TUYA_SUFFIX = 0x0000AA55;
constexpr size_t TUYA_HEADER_SIZE = 16;
constexpr size_t TUYA_MAX_PAYLOAD = 64 * 1024;
constexpr auto TUYA_TIMEOUT = std::chrono::seconds(4);
constexpr const char *TUYA_VERSION_33 = "3.3";
constexpr const char *TUYA_VERSION_34 = "3.4";

void Put32(std::vector<uint8_t> &out, uint32_t value)
{
	out.push_back(static_cast<uint8_t>(value >> 24));
	out.push_back(static_cast<uint8_t>(value >> 16));
	out.push_back(static_cast<uint8_t>(value >> 8));
	out.push_back(static_cast<uint8_t>(value));
}

uint32_t Get32(const uint8_t *p)
{
	return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) | (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

std::string String(const std::vector<uint8_t> &value)
{
	return std::string(value.begin(), value.end());
}

bool AesEcb(const std::vector<uint8_t> &input, const std::string &key, bool encrypt, bool padding, std::vector<uint8_t> &output)
{
	if (key.size() != 16 || (!padding && (input.size() % 16 != 0)))
		return false;
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (ctx == nullptr)
		return false;
	bool ok = EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), nullptr,
		reinterpret_cast<const unsigned char *>(key.data()), nullptr, encrypt ? 1 : 0) == 1;
	if (ok)
		ok = EVP_CIPHER_CTX_set_padding(ctx, padding ? 1 : 0) == 1;
	output.resize(input.size() + EVP_MAX_BLOCK_LENGTH);
	int first = 0;
	int last = 0;
	if (ok)
		ok = EVP_CipherUpdate(ctx, output.data(), &first, input.data(), static_cast<int>(input.size())) == 1;
	if (ok)
		ok = EVP_CipherFinal_ex(ctx, output.data() + first, &last) == 1;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
	{
		output.clear();
		return false;
	}
	output.resize(static_cast<size_t>(first + last));
	return true;
}

bool HmacSha256(const std::string &key, const uint8_t *data, size_t length, std::vector<uint8_t> &digest)
{
	digest.resize(EVP_MAX_MD_SIZE);
	unsigned int digestLength = 0;
	if (HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data, length, digest.data(), &digestLength) == nullptr)
		return false;
	digest.resize(digestLength);
	return true;
}

uint32_t Crc32(const uint8_t *data, size_t length)
{
	uint32_t crc = 0xFFFFFFFF;
	for (size_t i = 0; i < length; ++i)
	{
		crc ^= data[i];
		for (int bit = 0; bit < 8; ++bit)
			crc = (crc >> 1) ^ (0xEDB88320 & (0U - (crc & 1U)));
	}
	return crc ^ 0xFFFFFFFF;
}

bool Is34(double version)
{
	return version >= 3.4;
}

std::vector<uint8_t> VersionHeader(double version)
{
	const char *text = Is34(version) ? TUYA_VERSION_34 : TUYA_VERSION_33;
	std::vector<uint8_t> result(text, text + 3);
	result.insert(result.end(), 12, 0);
	return result;
}

bool PackFrame(unsigned int sequence, uint32_t command, const std::vector<uint8_t> &payload, bool useHmac,
	const std::string &key, std::vector<uint8_t> &frame)
{
	const size_t trailerSize = useHmac ? 36 : 8;
	if (payload.size() + trailerSize > TUYA_MAX_PAYLOAD)
		return false;
	frame.clear();
	frame.reserve(TUYA_HEADER_SIZE + payload.size() + trailerSize);
	Put32(frame, TUYA_PREFIX);
	Put32(frame, sequence);
	Put32(frame, command);
	Put32(frame, static_cast<uint32_t>(payload.size() + trailerSize));
	frame.insert(frame.end(), payload.begin(), payload.end());
	if (useHmac)
	{
		std::vector<uint8_t> mac;
		if (!HmacSha256(key, frame.data(), frame.size(), mac) || mac.size() != 32)
			return false;
		frame.insert(frame.end(), mac.begin(), mac.end());
	}
	else
	{
		Put32(frame, Crc32(frame.data(), frame.size()));
	}
	Put32(frame, TUYA_SUFFIX);
	return true;
}

struct TuyaFrame
{
	uint32_t command = 0;
	std::vector<uint8_t> payload;
};

bool UnpackFrame(const std::vector<uint8_t> &frame, bool useHmac, const std::string &key, TuyaFrame &message)
{
	if (frame.size() < TUYA_HEADER_SIZE + (useHmac ? 36 : 8) || Get32(frame.data()) != TUYA_PREFIX ||
		Get32(frame.data() + frame.size() - 4) != TUYA_SUFFIX)
		return false;
	const uint32_t length = Get32(frame.data() + 12);
	const size_t trailerSize = useHmac ? 36 : 8;
	if (length != frame.size() - TUYA_HEADER_SIZE || length < trailerSize)
		return false;
	const size_t contentLength = frame.size() - trailerSize;
	if (useHmac)
	{
		std::vector<uint8_t> expected;
		if (!HmacSha256(key, frame.data(), contentLength, expected) || expected.size() != 32 ||
			CRYPTO_memcmp(expected.data(), frame.data() + contentLength, 32) != 0)
			return false;
	}
	else if (Get32(frame.data() + contentLength) != Crc32(frame.data(), contentLength))
		return false;
	message.command = Get32(frame.data() + 8);
	message.payload.assign(frame.begin() + TUYA_HEADER_SIZE, frame.begin() + contentLength);
	// Standard 55AA replies have a four-byte return code before the data.
	if (message.payload.size() >= 4)
		message.payload.erase(message.payload.begin(), message.payload.begin() + 4);
	return true;
}

class TuyaConnection
{
public:
	TuyaConnection(const std::string &address, unsigned short port) : m_stream()
	{
		m_stream.expires_after(TUYA_TIMEOUT);
		m_stream.connect(address, std::to_string(port));
	}

	bool IsOpen() { return m_stream && m_stream.socket().is_open(); }

	bool ReceiveFrame(bool useHmac, const std::string &key, TuyaFrame &response)
	{
		if (!IsOpen())
			return false;
		std::array<uint8_t, TUYA_HEADER_SIZE> header{};
		m_stream.expires_after(TUYA_TIMEOUT);
		m_stream.read(reinterpret_cast<char *>(header.data()), static_cast<std::streamsize>(header.size()));
		if (m_stream.gcount() != static_cast<std::streamsize>(header.size()) || Get32(header.data()) != TUYA_PREFIX)
			return false;
		const uint32_t length = Get32(header.data() + 12);
		if (length < (useHmac ? 36 : 8) || length > TUYA_MAX_PAYLOAD)
			return false;
		std::vector<uint8_t> frame(header.begin(), header.end());
		const size_t oldSize = frame.size();
		frame.resize(oldSize + length);
		m_stream.expires_after(TUYA_TIMEOUT);
		m_stream.read(reinterpret_cast<char *>(frame.data() + oldSize), static_cast<std::streamsize>(length));
		if (m_stream.gcount() != static_cast<std::streamsize>(length))
			return false;
		return UnpackFrame(frame, useHmac, key, response);
	}

	bool Exchange(const std::vector<uint8_t> &request, bool useHmac, const std::string &key, TuyaFrame &response)
	{
		if (!Send(request))
			return false;
		return ReceiveFrame(useHmac, key, response);
	}

	bool ExchangeNonEmpty(const std::vector<uint8_t> &request, bool useHmac, const std::string &key, TuyaFrame &response, int maxFrames = 3)
	{
		if (!Send(request))
			return false;
		for (int i = 0; i < maxFrames; ++i)
		{
			if (!ReceiveFrame(useHmac, key, response))
				return false;
			if (!response.payload.empty())
				return true;
		}
		return false;
	}

	bool Send(const std::vector<uint8_t> &request)
	{
		if (!IsOpen())
			return false;
		m_stream.expires_after(TUYA_TIMEOUT);
		m_stream.write(reinterpret_cast<const char *>(request.data()), static_cast<std::streamsize>(request.size()));
		m_stream.flush();
		return static_cast<bool>(m_stream);
	}

private:
	boost::asio::ip::tcp::iostream m_stream;
};

bool MakeCommand(unsigned int sequence, uint32_t command, const std::vector<uint8_t> &rawPayload, double version,
	const std::string &key, std::vector<uint8_t> &frame)
{
	std::vector<uint8_t> payload = rawPayload;
	const bool hasProtocolHeader = command != 3 && command != 4 && command != 5 && command != 9 && command != 10 && command != 16 && command != 18;
	if (Is34(version))
	{
		if (hasProtocolHeader)
		{
			auto header = VersionHeader(version);
			header.insert(header.end(), payload.begin(), payload.end());
			payload.swap(header);
		}
		std::vector<uint8_t> encrypted;
		if (!AesEcb(payload, key, true, true, encrypted))
			return false;
		payload.swap(encrypted);
		return PackFrame(sequence, command, payload, true, key, frame);
	}

	if (command != 3 && command != 4 && command != 5 && command != 16)
	{
		std::vector<uint8_t> encrypted;
		if (!AesEcb(payload, key, true, true, encrypted))
			return false;
		payload.swap(encrypted);
	}
	if (hasProtocolHeader)
	{
		auto header = VersionHeader(version);
		header.insert(header.end(), payload.begin(), payload.end());
		payload.swap(header);
	}
	return PackFrame(sequence, command, payload, false, key, frame);
}

bool DecodeStatus(double version, const std::string &key, std::vector<uint8_t> payload, Json::Value &dps)
{
	if (Is34(version))
	{
		std::vector<uint8_t> plain;
		if (!AesEcb(payload, key, false, true, plain))
			return false;
		payload.swap(plain);
		const auto header = VersionHeader(version);
		if (payload.size() >= header.size() && std::equal(header.begin(), header.end(), payload.begin()))
			payload.erase(payload.begin(), payload.begin() + header.size());
	}
	else
	{
		const auto header = VersionHeader(version);
		if (payload.size() >= header.size() && std::equal(header.begin(), header.end(), payload.begin()))
			payload.erase(payload.begin(), payload.begin() + header.size());
		std::vector<uint8_t> plain;
		if (!AesEcb(payload, key, false, true, plain))
			return false;
		payload.swap(plain);
	}
	Json::Value root;
	Json::CharReaderBuilder builder;
	std::string errors;
	const std::string json = String(payload);
	std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
	if (!reader->parse(json.data(), json.data() + json.size(), &root, &errors) || !root.isObject())
		return false;
	if (root.isMember("dps"))
		dps = root["dps"];
	else if (root.isMember("data") && root["data"].isObject() && root["data"].isMember("dps"))
		dps = root["data"]["dps"];
	else
		return false;
	return dps.isObject();
}

bool DecodeSessionKeyResponse(const std::string &localKey, const TuyaFrame &response,
	const std::vector<uint8_t> &localNonce, std::vector<uint8_t> &remoteNonce)
{
	if (response.command != 4)
		return false;
	std::vector<uint8_t> plain;
	if (!AesEcb(response.payload, localKey, false, true, plain) || plain.size() < 48)
		return false;
	std::vector<uint8_t> expected;
	if (!HmacSha256(localKey, localNonce.data(), localNonce.size(), expected) || expected.size() != 32 ||
		CRYPTO_memcmp(expected.data(), plain.data() + 16, 32) != 0)
		return false;
	remoteNonce.assign(plain.begin(), plain.begin() + 16);
	return true;
}

bool NegotiateSession(TuyaConnection &connection, unsigned int &sequence, const std::string &localKey, std::string &sessionKey)
{
	std::vector<uint8_t> localNonce(16);
	if (RAND_bytes(localNonce.data(), static_cast<int>(localNonce.size())) != 1)
		return false;
	std::vector<uint8_t> request;
	if (!MakeCommand(sequence++, 3, localNonce, 3.4, localKey, request))
		return false;
	TuyaFrame response;
	if (!connection.ExchangeNonEmpty(request, true, localKey, response, 2))
		return false;
	std::vector<uint8_t> remoteNonce;
	if (!DecodeSessionKeyResponse(localKey, response, localNonce, remoteNonce))
		return false;
	std::vector<uint8_t> remoteMac;
	if (!HmacSha256(localKey, remoteNonce.data(), remoteNonce.size(), remoteMac))
		return false;
	request.clear();
	if (!MakeCommand(sequence++, 5, remoteMac, 3.4, localKey, request) || !connection.Send(request))
		return false;
	std::vector<uint8_t> sharedNonce(16);
	for (size_t i = 0; i < sharedNonce.size(); ++i)
		sharedNonce[i] = localNonce[i] ^ remoteNonce[i];
	std::vector<uint8_t> encrypted;
	if (!AesEcb(sharedNonce, localKey, true, false, encrypted) || encrypted.size() != 16)
		return false;
	sessionKey = String(encrypted);
	return true;
}

bool BuildJson(const Json::Value &root, std::vector<uint8_t> &payload)
{
	Json::StreamWriterBuilder builder;
	builder["indentation"] = "";
	const std::string json = Json::writeString(builder, root);
	payload.assign(json.begin(), json.end());
	return !payload.empty();
}

bool BuildQueryCommand(unsigned int &sequence, const std::string &deviceId, double version,
	const std::string &key, std::vector<uint8_t> &request)
{
	Json::Value query(Json::objectValue);
	if (!Is34(version))
	{
		query["gwId"] = deviceId;
		query["devId"] = deviceId;
		query["uid"] = deviceId;
		query["t"] = "0";
	}
	std::vector<uint8_t> body;
	if (!BuildJson(query, body) && !Is34(version))
		return false;
	const uint32_t command = Is34(version) ? 16 : 10;
	return MakeCommand(sequence++, command, body, version, key, request);
}

bool BuildUpdateDpsCommand(unsigned int &sequence, const std::vector<int> &updateDps, double version,
	const std::string &key, std::vector<uint8_t> &request)
{
	Json::Value dpArray(Json::arrayValue);
	for (const int dpId : updateDps)
	{
		if (dpId > 0)
			dpArray.append(dpId);
	}
	if (dpArray.empty())
		return false;
	Json::Value updJson(Json::objectValue);
	updJson["dpId"] = dpArray;
	std::vector<uint8_t> body;
	if (!BuildJson(updJson, body))
		return false;
	return MakeCommand(sequence++, 18, body, version, key, request);
}

bool BuildSetDpCommand(unsigned int &sequence, const std::string &deviceId, int dp, const Json::Value &value,
	double version, const std::string &key, std::vector<uint8_t> &request)
{
	Json::Value root(Json::objectValue);
	if (Is34(version))
	{
		root["protocol"] = 5;
		root["t"] = static_cast<Json::Int64>(std::time(nullptr));
		root["data"]["dps"][std::to_string(dp)] = value;
	}
	else
	{
		root["devId"] = deviceId;
		root["uid"] = deviceId;
		root["t"] = "0";
		root["dps"][std::to_string(dp)] = value;
	}
	std::vector<uint8_t> body;
	if (!BuildJson(root, body))
		return false;
	return MakeCommand(sequence++, Is34(version) ? 13 : 7, body, version, key, request);
}

bool BuildHeartbeatCommand(unsigned int &sequence, const std::string &deviceId, double version,
	const std::string &key, std::vector<uint8_t> &request)
{
	Json::Value hb(Json::objectValue);
	hb["gwId"] = deviceId;
	hb["devId"] = deviceId;
	std::vector<uint8_t> body;
	if (!BuildJson(hb, body))
		return false;
	return MakeCommand(sequence++, 9, body, version, key, request);
}

class PersistentSocket
{
public:
	PersistentSocket() = default;
	~PersistentSocket() { Close(); }
	PersistentSocket(const PersistentSocket &) = delete;
	PersistentSocket &operator=(const PersistentSocket &) = delete;

	void Close()
	{
#ifndef _WIN32
		if (m_fd >= 0)
		{
			::close(m_fd);
			m_fd = -1;
		}
#else
		if (m_fd != INVALID_SOCKET)
		{
			::closesocket(m_fd);
			m_fd = INVALID_SOCKET;
		}
#endif
	}

	bool IsOpen() const
	{
#ifndef _WIN32
		return m_fd >= 0;
#else
		return m_fd != INVALID_SOCKET;
#endif
	}

	bool Connect(const std::string &address, unsigned short port, int timeoutMs, const std::atomic<bool> &stopping)
	{
		Close();
		struct addrinfo hints{};
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		struct addrinfo *res = nullptr;
		const std::string portStr = std::to_string(port);
		if (getaddrinfo(address.c_str(), portStr.c_str(), &hints, &res) != 0 || res == nullptr)
			return false;

		bool ok = false;
		for (struct addrinfo *rp = res; rp != nullptr && !stopping.load(); rp = rp->ai_next)
		{
			const auto fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
#ifndef _WIN32
			if (fd < 0)
				continue;
			const int flags = ::fcntl(fd, F_GETFL, 0);
			if (flags >= 0)
				::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#else
			if (fd == INVALID_SOCKET)
				continue;
			u_long nonblock = 1;
			::ioctlsocket(fd, FIONBIO, &nonblock);
#endif
			m_fd = fd;
			const int rc = ::connect(m_fd, rp->ai_addr, static_cast<int>(rp->ai_addrlen));
			if (rc == 0)
			{
				ok = true;
				break;
			}
#ifndef _WIN32
			if (errno == EINPROGRESS)
#else
			if (WSAGetLastError() == WSAEWOULDBLOCK)
#endif
			{
				const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
				while (!stopping.load())
				{
					const auto now = std::chrono::steady_clock::now();
					if (now >= deadline)
						break;
					const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
					const int waitMs = std::min(100, std::max(1, rem));
					struct pollfd pfd{};
					pfd.fd = m_fd;
					pfd.events = POLLOUT;
#ifndef _WIN32
					const int pr = ::poll(&pfd, 1, waitMs);
#else
					const int pr = ::WSAPoll(&pfd, 1, waitMs);
#endif
					if (pr > 0)
					{
						int soErr = 0;
						socklen_t len = sizeof(soErr);
						if (::getsockopt(m_fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&soErr), &len) == 0 && soErr == 0)
							ok = true;
						break;
					}
					if (pr < 0)
					{
#ifndef _WIN32
						if (errno == EINTR)
							continue;
#endif
						break;
					}
				}
				if (ok)
					break;
			}
			Close();
		}
		freeaddrinfo(res);
		if (!ok)
		{
			Close();
			return false;
		}
		int one = 1;
		::setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&one), sizeof(one));
		::setsockopt(m_fd, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char *>(&one), sizeof(one));
		return true;
	}

	int WaitReadable(int timeoutMs) const
	{
		if (!IsOpen())
			return -1;
		struct pollfd pfd{};
		pfd.fd = m_fd;
		pfd.events = POLLIN;
#ifndef _WIN32
		const int pr = ::poll(&pfd, 1, timeoutMs);
		if (pr < 0)
			return (errno == EINTR) ? 0 : -1;
#else
		const int pr = ::WSAPoll(&pfd, 1, timeoutMs);
		if (pr < 0)
			return -1;
#endif
		if (pr == 0)
			return 0;
		if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
			return (pfd.revents & POLLIN) ? 1 : -1;
		return (pfd.revents & POLLIN) ? 1 : 0;
	}

	bool SendAll(const std::vector<uint8_t> &data, int timeoutMs, const std::atomic<bool> &stopping)
	{
		if (!IsOpen())
			return false;
		size_t sent = 0;
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
		while (sent < data.size() && !stopping.load())
		{
			const auto now = std::chrono::steady_clock::now();
			if (now >= deadline)
				return false;
			const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
			struct pollfd pfd{};
			pfd.fd = m_fd;
			pfd.events = POLLOUT;
#ifndef _WIN32
			const int pr = ::poll(&pfd, 1, std::min(100, std::max(1, rem)));
			if (pr < 0)
			{
				if (errno == EINTR)
					continue;
				return false;
			}
#else
			const int pr = ::WSAPoll(&pfd, 1, std::min(100, std::max(1, rem)));
			if (pr < 0)
				return false;
#endif
			if (pr == 0)
				continue;
			if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
				return false;
#ifndef _WIN32
			const ssize_t n = ::send(m_fd, reinterpret_cast<const char *>(data.data() + sent), data.size() - sent, MSG_NOSIGNAL);
			if (n < 0)
			{
				if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
					continue;
				return false;
			}
#else
			const int n = ::send(m_fd, reinterpret_cast<const char *>(data.data() + sent), static_cast<int>(data.size() - sent), 0);
			if (n < 0)
			{
				if (WSAGetLastError() == WSAEWOULDBLOCK)
					continue;
				return false;
			}
#endif
			if (n == 0)
				return false;
			sent += static_cast<size_t>(n);
		}
		return sent == data.size();
	}

	bool RecvExact(uint8_t *buf, size_t size, int timeoutMs, const std::atomic<bool> &stopping)
	{
		if (!IsOpen())
			return false;
		size_t got = 0;
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
		while (got < size && !stopping.load())
		{
			const auto now = std::chrono::steady_clock::now();
			if (now >= deadline)
				return false;
			const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
			const int pr = WaitReadable(std::min(100, std::max(1, rem)));
			if (pr < 0)
				return false;
			if (pr == 0)
				continue;
#ifndef _WIN32
			const ssize_t n = ::recv(m_fd, reinterpret_cast<char *>(buf + got), size - got, 0);
			if (n < 0)
			{
				if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
					continue;
				return false;
			}
#else
			const int n = ::recv(m_fd, reinterpret_cast<char *>(buf + got), static_cast<int>(size - got), 0);
			if (n < 0)
			{
				if (WSAGetLastError() == WSAEWOULDBLOCK)
					continue;
				return false;
			}
#endif
			if (n == 0)
				return false;
			got += static_cast<size_t>(n);
		}
		return got == size;
	}

	bool ReceiveFrame(bool useHmac, const std::string &key, TuyaFrame &response, int timeoutMs, const std::atomic<bool> &stopping)
	{
		std::array<uint8_t, TUYA_HEADER_SIZE> header{};
		if (!RecvExact(header.data(), header.size(), timeoutMs, stopping) || Get32(header.data()) != TUYA_PREFIX)
			return false;
		const uint32_t length = Get32(header.data() + 12);
		if (length < (useHmac ? 36 : 8) || length > TUYA_MAX_PAYLOAD)
			return false;
		std::vector<uint8_t> frame(header.begin(), header.end());
		const size_t oldSize = frame.size();
		frame.resize(oldSize + length);
		if (!RecvExact(frame.data() + oldSize, length, timeoutMs, stopping))
			return false;
		return UnpackFrame(frame, useHmac, key, response);
	}

private:
#ifndef _WIN32
	int m_fd = -1;
#else
	SOCKET m_fd = INVALID_SOCKET;
#endif
};

bool NegotiateSessionSock(PersistentSocket &sock, unsigned int &sequence, const std::string &localKey,
	std::string &sessionKey, const std::atomic<bool> &stopping)
{
	std::vector<uint8_t> localNonce(16);
	if (RAND_bytes(localNonce.data(), static_cast<int>(localNonce.size())) != 1)
		return false;
	std::vector<uint8_t> request;
	if (!MakeCommand(sequence++, 3, localNonce, 3.4, localKey, request) || !sock.SendAll(request, 4000, stopping))
		return false;
	TuyaFrame response;
	bool gotNonEmpty = false;
	for (int i = 0; i < 2; ++i)
	{
		if (!sock.ReceiveFrame(true, localKey, response, 4000, stopping))
			return false;
		if (!response.payload.empty())
		{
			gotNonEmpty = true;
			break;
		}
	}
	if (!gotNonEmpty)
		return false;
	std::vector<uint8_t> remoteNonce;
	if (!DecodeSessionKeyResponse(localKey, response, localNonce, remoteNonce))
		return false;
	std::vector<uint8_t> remoteMac;
	if (!HmacSha256(localKey, remoteNonce.data(), remoteNonce.size(), remoteMac))
		return false;
	request.clear();
	if (!MakeCommand(sequence++, 5, remoteMac, 3.4, localKey, request) || !sock.SendAll(request, 4000, stopping))
		return false;
	std::vector<uint8_t> sharedNonce(16);
	for (size_t i = 0; i < sharedNonce.size(); ++i)
		sharedNonce[i] = localNonce[i] ^ remoteNonce[i];
	std::vector<uint8_t> encrypted;
	if (!AesEcb(sharedNonce, localKey, true, false, encrypted) || encrypted.size() != 16)
		return false;
	sessionKey = String(encrypted);
	return true;
}

std::string UdpBroadcastKey()
{
	static constexpr char SEED[] = "yGAdlopoPVldABfn";
	unsigned char digest[EVP_MAX_MD_SIZE]{};
	unsigned int length = 0;
	if (EVP_Digest(SEED, sizeof(SEED) - 1, digest, &length, EVP_md5(), nullptr) != 1 || length != 16)
		return {};
	return std::string(reinterpret_cast<const char *>(digest), length);
}

bool ParseDiscoveryPacket(const uint8_t *data, size_t size, const std::string &senderIp, const std::string &udpKey, TuyaLanDevice &device)
{
	std::vector<uint8_t> raw(data, data + size);
	TuyaFrame frame;
	if (!UnpackFrame(raw, false, std::string(), frame) || frame.payload.empty())
		return false;

	std::string json;
	if (frame.payload.size() >= 2 && frame.payload.front() == '{' && frame.payload.back() == '}')
	{
		json = String(frame.payload);
	}
	else
	{
		std::vector<uint8_t> plain;
		if (!AesEcb(frame.payload, udpKey, false, true, plain))
			return false;
		json = String(plain);
	}

	Json::Value root;
	Json::CharReaderBuilder builder;
	std::string errors;
	std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
	if (!reader->parse(json.data(), json.data() + json.size(), &root, &errors) || !root.isObject())
		return false;

	if (!root.isMember("gwId") || !root["gwId"].isString())
		return false;
	device.id = root["gwId"].asString();
	if (device.id.empty())
		return false;
	device.ip = (root.isMember("ip") && root["ip"].isString() && !root["ip"].asString().empty())
		? root["ip"].asString() : senderIp;
	device.version = 3.3;
	if (root.isMember("version"))
	{
		if (root["version"].isString())
		{
			const double parsed = std::strtod(root["version"].asString().c_str(), nullptr);
			if (parsed > 0.0)
				device.version = parsed;
		}
		else if (root["version"].isNumeric())
		{
			const double parsed = root["version"].asDouble();
			if (parsed > 0.0)
				device.version = parsed;
		}
	}
	return !device.ip.empty();
}

} // namespace

CTuyaLanClient::CTuyaLanClient(std::string deviceId, std::string localKey, double protocolVersion)
	: m_deviceId(std::move(deviceId)), m_localKey(std::move(localKey)), m_protocolVersion(protocolVersion)
{
}

bool CTuyaLanClient::Query(const std::string &address, unsigned short port, Json::Value &dps, std::string &error,
	const std::vector<int> &updateDps)
{
	if (m_deviceId.empty() || m_localKey.size() != 16 || (m_protocolVersion != 3.3 && m_protocolVersion != 3.4))
	{
		error = "TinyTuya requires a device ID, 16-character local key and protocol 3.3 or 3.4";
		return false;
	}
	bool tryUpdateDps = !updateDps.empty();
	const auto attemptOnce = [&]() -> bool {
		m_sequence = 1;
		try
		{
			TuyaConnection connection(address, port);
			if (!connection.IsOpen())
			{
				error = "Connection to the Tuya device failed";
				return false;
			}
			std::string key = m_localKey;
			if (Is34(m_protocolVersion) && !NegotiateSession(connection, m_sequence, m_localKey, key))
			{
				error = "Tuya 3.4 session-key negotiation failed";
				return false;
			}
			Json::Value merged(Json::objectValue);
			const auto mergeDps = [&merged](const Json::Value &src) {
				if (!src.isObject())
					return;
				for (const auto &member : src.getMemberNames())
					merged[member] = src[member];
			};
			if (tryUpdateDps)
			{
				Json::Value updJson(Json::objectValue);
				Json::Value dpArray(Json::arrayValue);
				for (const int dpId : updateDps)
				{
					if (dpId > 0)
						dpArray.append(dpId);
				}
				if (!dpArray.empty())
				{
					updJson["dpId"] = dpArray;
					std::vector<uint8_t> updBody;
					std::vector<uint8_t> updRequest;
					if (BuildJson(updJson, updBody) &&
						MakeCommand(m_sequence++, 18, updBody, m_protocolVersion, key, updRequest))
					{
						TuyaFrame updResponse;
						if (!connection.Exchange(updRequest, Is34(m_protocolVersion), key, updResponse))
						{
							tryUpdateDps = false;
							error = "Tuya UPDATEDPS request failed";
							return false;
						}
						if (!updResponse.payload.empty())
						{
							Json::Value updDps;
							if (DecodeStatus(m_protocolVersion, key, updResponse.payload, updDps))
								mergeDps(updDps);
						}
					}
				}
			}
			Json::Value query(Json::objectValue);
			if (Is34(m_protocolVersion))
				query = Json::Value(Json::objectValue);
			else
			{
				query["gwId"] = m_deviceId;
				query["devId"] = m_deviceId;
				query["uid"] = m_deviceId;
				query["t"] = "0";
			}
			std::vector<uint8_t> body;
			if (!BuildJson(query, body) && !Is34(m_protocolVersion))
			{
				error = "Could not encode Tuya status request";
				return false;
			}
			std::vector<uint8_t> request;
			const uint32_t command = Is34(m_protocolVersion) ? 16 : 10;
			if (!MakeCommand(m_sequence++, command, body, m_protocolVersion, key, request))
			{
				error = "Could not encode Tuya status request";
				return false;
			}
			if (!connection.Send(request))
			{
				error = "Could not send Tuya status request";
				return false;
			}
			bool gotQueryReply = false;
			bool gotStatusFrame = false;
			for (int i = 0; i < 4; ++i)
			{
				TuyaFrame response;
				if (!connection.ReceiveFrame(Is34(m_protocolVersion), key, response))
					break;
				if (response.payload.empty())
					continue;
				Json::Value frameDps;
				if (DecodeStatus(m_protocolVersion, key, response.payload, frameDps))
				{
					mergeDps(frameDps);
					gotStatusFrame = true;
					if (response.command == command)
					{
						gotQueryReply = true;
						break;
					}
				}
			}
			if (!gotQueryReply && !gotStatusFrame)
			{
				error = "Tuya status response could not be verified or decoded";
				return false;
			}
			dps = std::move(merged);
			return true;
		}
		catch (const std::exception &e)
		{
			error = std::string("Tuya LAN error: ") + e.what();
			return false;
		}
	};
	for (int attempt = 0; attempt < 2; ++attempt)
	{
		if (attempt > 0)
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
		if (attemptOnce())
			return true;
	}
	return false;
}

bool CTuyaLanClient::SetDP(const std::string &address, unsigned short port, int dp, const Json::Value &value, std::string &error)
{
	if (m_deviceId.empty() || m_localKey.size() != 16 || (m_protocolVersion != 3.3 && m_protocolVersion != 3.4) || dp < 1)
	{
		error = "TinyTuya command configuration is invalid";
		return false;
	}
	const auto attemptOnce = [&]() -> bool {
		m_sequence = 1;
		try
		{
			TuyaConnection connection(address, port);
			if (!connection.IsOpen())
			{
				error = "Connection to the Tuya device failed";
				return false;
			}
			std::string key = m_localKey;
			if (Is34(m_protocolVersion) && !NegotiateSession(connection, m_sequence, m_localKey, key))
			{
				error = "Tuya 3.4 session-key negotiation failed";
				return false;
			}
			Json::Value root(Json::objectValue);
			if (Is34(m_protocolVersion))
			{
				root["protocol"] = 5;
				root["t"] = static_cast<Json::Int64>(std::time(nullptr));
				root["data"]["dps"][std::to_string(dp)] = value;
			}
			else
			{
				root["devId"] = m_deviceId;
				root["uid"] = m_deviceId;
				root["t"] = "0";
				root["dps"][std::to_string(dp)] = value;
			}
			std::vector<uint8_t> body;
			std::vector<uint8_t> request;
			if (!BuildJson(root, body) || !MakeCommand(m_sequence++, Is34(m_protocolVersion) ? 13 : 7, body, m_protocolVersion, key, request))
			{
				error = "Could not encode Tuya command";
				return false;
			}
			TuyaFrame response;
			if (!connection.Exchange(request, Is34(m_protocolVersion), key, response))
			{
				error = "Tuya command was not acknowledged";
				return false;
			}
			return true;
		}
		catch (const std::exception &e)
		{
			error = std::string("Tuya LAN error: ") + e.what();
			return false;
		}
	};
	for (int attempt = 0; attempt < 2; ++attempt)
	{
		if (attempt > 0)
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
		if (attemptOnce())
			return true;
	}
	return false;
}

std::map<std::string, TuyaLanDevice> CTuyaLanClient::Discover(int timeoutSeconds, const std::set<std::string> &expectedIds)
{
	std::map<std::string, TuyaLanDevice> discovered;
	if (timeoutSeconds < 1)
		timeoutSeconds = 1;
	else if (timeoutSeconds > 30)
		timeoutSeconds = 30;

	const std::string udpKey = UdpBroadcastKey();
	if (udpKey.size() != 16)
		return discovered;

	try
	{
		boost::asio::io_context io;
		struct Listener
		{
			boost::asio::ip::udp::socket socket;
			boost::asio::ip::udp::endpoint sender;
			std::array<uint8_t, 2048> buffer{};
			explicit Listener(boost::asio::io_context &ctx) : socket(ctx) {}
		};

		std::vector<std::unique_ptr<Listener>> listeners;
		static constexpr unsigned short PORTS[] = { 6666, 6667 };
		for (const unsigned short port : PORTS)
		{
			auto listener = std::make_unique<Listener>(io);
			boost::system::error_code ec;
			const boost::asio::ip::udp::endpoint ep(boost::asio::ip::udp::v4(), port);
			listener->socket.open(ep.protocol(), ec);
			if (ec)
				continue;
			listener->socket.set_option(boost::asio::ip::udp::socket::reuse_address(true), ec);
#ifdef SO_REUSEPORT
			int one = 1;
			setsockopt(listener->socket.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
			listener->socket.bind(ep, ec);
			if (ec)
				continue;
			listeners.push_back(std::move(listener));
		}

		if (listeners.empty())
			return discovered;

		boost::asio::steady_timer timer(io, std::chrono::seconds(timeoutSeconds));
		const auto stopDiscovery = [&]() {
			timer.cancel();
			for (auto &listener : listeners)
			{
				boost::system::error_code ignored;
				listener->socket.close(ignored);
			}
			io.stop();
		};

		std::function<void(Listener *)> startReceive;
		startReceive = [&](Listener *listener) {
			listener->socket.async_receive_from(
				boost::asio::buffer(listener->buffer), listener->sender,
				[&, listener](const boost::system::error_code &ec, const std::size_t bytes) {
					if (!ec && bytes > 0)
					{
						TuyaLanDevice dev;
						if (ParseDiscoveryPacket(listener->buffer.data(), bytes,
							listener->sender.address().to_string(), udpKey, dev))
						{
							discovered[dev.id] = std::move(dev);
							if (!expectedIds.empty())
							{
								const bool allFound = std::all_of(expectedIds.begin(), expectedIds.end(),
									[&](const std::string &id) { return discovered.find(id) != discovered.end(); });
								if (allFound)
								{
									stopDiscovery();
									return;
								}
							}
						}
					}
					if (ec != boost::asio::error::operation_aborted && listener->socket.is_open())
						startReceive(listener);
				});
		};

		for (auto &listener : listeners)
			startReceive(listener.get());

		timer.async_wait([&](const boost::system::error_code &ec) {
			if (!ec)
				stopDiscovery();
		});

		io.run();
	}
	catch (const std::exception &)
	{
	}

	return discovered;
}

CTuyaLanSession::CTuyaLanSession(std::string deviceId, std::string localKey, std::string address, unsigned short port,
	double protocolVersion, int refreshSeconds, std::vector<int> updateDps,
	DpsCallback onDps, StateCallback onState, AliveCallback onAlive)
	: m_deviceId(std::move(deviceId)), m_localKey(std::move(localKey)), m_address(std::move(address)),
	  m_port(port ? port : 6668), m_protocolVersion(protocolVersion), m_refreshSeconds(std::max(15, refreshSeconds)),
	  m_updateDps(std::move(updateDps)), m_onDps(std::move(onDps)), m_onState(std::move(onState)), m_onAlive(std::move(onAlive))
{
}

CTuyaLanSession::~CTuyaLanSession()
{
	Stop();
}

void CTuyaLanSession::Start()
{
	if (m_thread.joinable())
		return;
	m_stopping.store(false);
	m_thread = std::thread(&CTuyaLanSession::Run, this);
}

void CTuyaLanSession::Stop()
{
	m_stopping.store(true);
	{
		std::lock_guard<std::mutex> lock(m_cmdMutex);
		if (m_pendingCmd.active && !m_pendingCmd.done)
		{
			m_pendingCmd.ok = false;
			m_pendingCmd.done = true;
			m_pendingCmd.error = "Tuya LAN session stopped";
		}
	}
	m_cmdCv.notify_all();
	if (m_thread.joinable())
		m_thread.join();
	m_connected.store(false);
}

bool CTuyaLanSession::SetDP(int dp, const Json::Value &value, std::string &error)
{
	if (dp < 1)
	{
		error = "Invalid Tuya DP";
		return false;
	}
	std::lock_guard<std::mutex> callLock(m_cmdCallMutex);
	if (!m_connected.load() || m_stopping.load())
	{
		error = "Tuya LAN session is not connected";
		return false;
	}
	std::unique_lock<std::mutex> lock(m_cmdMutex);
	m_pendingCmd = PendingCommand{};
	m_pendingCmd.active = true;
	m_pendingCmd.dp = dp;
	m_pendingCmd.value = value;
	const bool completed = m_cmdCv.wait_for(lock, std::chrono::seconds(4), [this]() {
		return m_pendingCmd.done || m_stopping.load();
	});
	const bool ok = completed && m_pendingCmd.ok;
	if (!ok)
		error = m_pendingCmd.error.empty() ? "Tuya LAN command timed out" : m_pendingCmd.error;
	m_pendingCmd = PendingCommand{};
	return ok;
}

void CTuyaLanSession::Run()
{
	if (m_deviceId.empty() || m_localKey.size() != 16 || (m_protocolVersion != 3.3 && m_protocolVersion != 3.4) || m_address.empty())
		return;

	const auto sleepInterruptible = [this](int seconds) {
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
		while (!m_stopping.load() && std::chrono::steady_clock::now() < deadline)
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
	};

	const auto failPendingCmd = [this](const std::string &reason) {
		bool notify = false;
		{
			std::lock_guard<std::mutex> lock(m_cmdMutex);
			if (m_pendingCmd.active && !m_pendingCmd.done)
			{
				m_pendingCmd.ok = false;
				m_pendingCmd.done = true;
				m_pendingCmd.error = reason;
				notify = true;
			}
		}
		if (notify)
			m_cmdCv.notify_all();
	};

	int reconnectDelaySec = 5;
	bool reportedInitialFail = false;

	while (!m_stopping.load())
	{
		PersistentSocket sock;
		unsigned int sequence = 1;
		std::string key = m_localKey;
		std::string error;

		if (!sock.Connect(m_address, m_port, 4000, m_stopping))
		{
			if (m_stopping.load())
				break;
			error = "Connection to the Tuya device failed";
			if (!reportedInitialFail && m_onState)
			{
				reportedInitialFail = true;
				m_onState(false, error);
			}
			sleepInterruptible(reconnectDelaySec);
			reconnectDelaySec = std::min(60, reconnectDelaySec * 2);
			continue;
		}

		if (Is34(m_protocolVersion) && !NegotiateSessionSock(sock, sequence, m_localKey, key, m_stopping))
		{
			sock.Close();
			if (m_stopping.load())
				break;
			error = "Tuya 3.4 session-key negotiation failed";
			if (!reportedInitialFail && m_onState)
			{
				reportedInitialFail = true;
				m_onState(false, error);
			}
			sleepInterruptible(reconnectDelaySec);
			reconnectDelaySec = std::min(60, reconnectDelaySec * 2);
			continue;
		}

		m_connected.store(true);
		reconnectDelaySec = 5;
		reportedInitialFail = false;
		if (m_onState)
			m_onState(true, std::string());

		const auto connectedAt = std::chrono::steady_clock::now();
		auto lastRx = connectedAt;
		auto nextHeartbeat = connectedAt + std::chrono::seconds(20);
		auto nextRefresh = connectedAt + std::chrono::seconds(m_refreshSeconds);
		bool pendingFullQuery = false;
		std::chrono::steady_clock::time_point fullQueryAt{};
		std::chrono::steady_clock::time_point cmdSentAt{};
		const uint32_t queryCmd = Is34(m_protocolVersion) ? 16 : 10;
		const uint32_t controlCmd = Is34(m_protocolVersion) ? 13 : 7;
		std::string disconnectReason;

		// Initial status refresh right after connect
		{
			std::vector<uint8_t> req;
			if (!m_updateDps.empty() && BuildUpdateDpsCommand(sequence, m_updateDps, m_protocolVersion, key, req))
			{
				if (!sock.SendAll(req, 4000, m_stopping))
					disconnectReason = "Initial UPDATEDPS send failed";
				else
				{
					pendingFullQuery = true;
					fullQueryAt = connectedAt + std::chrono::milliseconds(250);
				}
			}
			else if (!BuildQueryCommand(sequence, m_deviceId, m_protocolVersion, key, req) || !sock.SendAll(req, 4000, m_stopping))
			{
				disconnectReason = "Initial status query send failed";
			}
		}

		while (!m_stopping.load() && disconnectReason.empty())
		{
			const auto now = std::chrono::steady_clock::now();

			// 1. Dispatch or timeout queued SetDP command
			bool sendCmd = false;
			int cmdDp = 1;
			Json::Value cmdVal;
			bool cmdTimedOut = false;
			{
				std::lock_guard<std::mutex> lock(m_cmdMutex);
				if (m_pendingCmd.active && !m_pendingCmd.sent && !m_pendingCmd.done)
				{
					sendCmd = true;
					cmdDp = m_pendingCmd.dp;
					cmdVal = m_pendingCmd.value;
					m_pendingCmd.sent = true;
				}
				else if (m_pendingCmd.active && m_pendingCmd.sent && !m_pendingCmd.done &&
					(now - cmdSentAt) >= std::chrono::milliseconds(3000))
				{
					m_pendingCmd.ok = false;
					m_pendingCmd.done = true;
					m_pendingCmd.error = "Tuya command was not acknowledged";
					cmdTimedOut = true;
				}
			}
			if (cmdTimedOut)
			{
				m_cmdCv.notify_all();
				disconnectReason = "Command acknowledgement timeout";
				break;
			}
			if (sendCmd)
			{
				std::vector<uint8_t> req;
				if (!BuildSetDpCommand(sequence, m_deviceId, cmdDp, cmdVal, m_protocolVersion, key, req) ||
					!sock.SendAll(req, 4000, m_stopping))
				{
					failPendingCmd("Failed to send Tuya LAN command");
					disconnectReason = "Command send failed";
					break;
				}
				cmdSentAt = now;
				nextHeartbeat = now + std::chrono::seconds(20);
			}

			// 2. Follow-up full query shortly after UPDATEDPS
			if (pendingFullQuery && now >= fullQueryAt)
			{
				pendingFullQuery = false;
				std::vector<uint8_t> req;
				if (!BuildQueryCommand(sequence, m_deviceId, m_protocolVersion, key, req) ||
					!sock.SendAll(req, 4000, m_stopping))
				{
					disconnectReason = "Status query send failed";
					break;
				}
				nextHeartbeat = now + std::chrono::seconds(20);
			}

			// 3. Periodic full status refresh
			if (now >= nextRefresh)
			{
				nextRefresh = now + std::chrono::seconds(m_refreshSeconds);
				nextHeartbeat = now + std::chrono::seconds(20);
				std::vector<uint8_t> req;
				if (!m_updateDps.empty() && BuildUpdateDpsCommand(sequence, m_updateDps, m_protocolVersion, key, req))
				{
					if (!sock.SendAll(req, 4000, m_stopping))
					{
						disconnectReason = "UPDATEDPS send failed";
						break;
					}
					pendingFullQuery = true;
					fullQueryAt = now + std::chrono::milliseconds(250);
				}
				else if (!BuildQueryCommand(sequence, m_deviceId, m_protocolVersion, key, req) ||
					!sock.SendAll(req, 4000, m_stopping))
				{
					disconnectReason = "Status query send failed";
					break;
				}
			}

			// 4. Keep-alive heartbeat every 20 s (devices drop idle TCP ~30 s)
			if (now >= nextHeartbeat)
			{
				nextHeartbeat = now + std::chrono::seconds(20);
				std::vector<uint8_t> req;
				if (!BuildHeartbeatCommand(sequence, m_deviceId, m_protocolVersion, key, req) ||
					!sock.SendAll(req, 4000, m_stopping))
				{
					disconnectReason = "Heartbeat send failed";
					break;
				}
			}

			// 5. Dead-connection watchdog (no frames/heartbeat ACKs for > 65 s)
			if ((now - lastRx) >= std::chrono::seconds(65))
			{
				disconnectReason = "No response to LAN heartbeats";
				break;
			}

			// 6. Wait for incoming frames (50 ms tick keeps Stop/SetDP responsive)
			const int ready = sock.WaitReadable(50);
			if (ready < 0)
			{
				disconnectReason = "Peer closed connection";
				break;
			}
			if (ready == 0)
				continue;

			TuyaFrame frame;
			if (!sock.ReceiveFrame(Is34(m_protocolVersion), key, frame, 4000, m_stopping))
			{
				if (!m_stopping.load())
					disconnectReason = "Connection closed or invalid frame";
				break;
			}
			lastRx = std::chrono::steady_clock::now();
			if (m_onAlive)
				m_onAlive();

			Json::Value frameDps;
			const bool decoded = !frame.payload.empty() && DecodeStatus(m_protocolVersion, key, frame.payload, frameDps);

			// Complete pending SetDP command on control ACK or matching DP push
			{
				bool notify = false;
				{
					std::lock_guard<std::mutex> lock(m_cmdMutex);
					if (m_pendingCmd.active && m_pendingCmd.sent && !m_pendingCmd.done)
					{
						const std::string dpKey = std::to_string(m_pendingCmd.dp);
						if (frame.command == controlCmd || (decoded && frameDps.isObject() && frameDps.isMember(dpKey)))
						{
							m_pendingCmd.ok = true;
							m_pendingCmd.done = true;
							notify = true;
						}
					}
				}
				if (notify)
					m_cmdCv.notify_all();
			}

			if (decoded && frameDps.isObject() && !frameDps.empty() && m_onDps)
				m_onDps(frameDps, frame.command == queryCmd);
		}

		sock.Close();
		m_connected.store(false);
		failPendingCmd(disconnectReason.empty() ? "Tuya LAN connection closed" : disconnectReason);
		if (!m_stopping.load() && m_onState)
			m_onState(false, disconnectReason);
		if (!m_stopping.load())
		{
			sleepInterruptible(reconnectDelaySec);
			reconnectDelaySec = std::min(60, reconnectDelaySec * 2);
		}
	}
}
