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
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <memory>
#include <thread>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <sys/socket.h>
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

	if (command != 3 && command != 4 && command != 5 && command != 9 && command != 16)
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
