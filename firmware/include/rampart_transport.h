#pragma once

// =============================================================================
// Rampart Transport Abstraction Layer
// =============================================================================
//
// Abstract interface for MQTT transport. Implementations (WiFi, LTE, Iridium,
// etc.) provide concrete classes so that application code can publish events
// without knowing which transport is active.
//
// A compile-time flag or runtime selection chooses the transport.
// =============================================================================

#include <Arduino.h>

// Callback signature for inbound MQTT messages.
// Matches PubSubClient's callback: void(char* topic, byte* payload, unsigned int length)
typedef void (*RampartMqttCallbackFn)(char* topic, byte* payload, unsigned int length);

class RampartTransport {
public:
  virtual ~RampartTransport() {}

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  /// Initialize transport hardware (WiFi radio, LTE modem, satellite modem, etc.).
  /// Returns true if the transport is ready for connect().
  virtual bool begin() = 0;

  /// Establish MQTT connection to the backend.
  /// Returns true on success.
  virtual bool connect() = 0;

  /// Clean MQTT disconnect.
  virtual bool disconnect() = 0;

  /// Returns true if the MQTT session is currently active.
  virtual bool isConnected() = 0;

  // ---------------------------------------------------------------------------
  // Messaging
  // ---------------------------------------------------------------------------

  /// Publish a message to the given topic.
  /// Returns true if the broker acknowledged the publish.
  virtual bool publish(const char* topic, const char* payload) = 0;

  /// Subscribe to a topic for inbound messages.
  virtual bool subscribe(const char* topic) = 0;

  /// Register the callback for inbound MQTT messages.
  /// Must be called before connect().
  virtual void setCallback(RampartMqttCallbackFn fn) = 0;

  // ---------------------------------------------------------------------------
  // Maintenance
  // ---------------------------------------------------------------------------

  /// Process transport events (call from loop()).
  virtual void loop() = 0;

  /// Synchronize system time via the transport's available mechanism.
  /// Returns true if time was successfully synced.
  virtual bool syncTime() = 0;

  // ---------------------------------------------------------------------------
  // Diagnostics
  // ---------------------------------------------------------------------------

  /// Human-readable transport name for logging.
  virtual const char* transportName() = 0;
};
