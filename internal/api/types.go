// Package api holds the wire types shared by the CA server and clients,
// plus the proof-of-possession helpers. Spec: api/openapi.yaml.
package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

type EnrollRequest struct {
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	OSVersion       string `json:"os_version"`
	Serial          string `json:"serial,omitempty"`
	DevicePublicKey string `json:"device_public_key"` // authorized_keys format
	KeyProtection   string `json:"key_protection"`
	Attestation     string `json:"attestation,omitempty"` // base64, platform specific
	Timestamp       int64  `json:"timestamp"`
	Proof           string `json:"proof"` // base64(ssh wire Signature) by device key
}

type DeviceResponse struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Platform      string    `json:"platform"`
	KeyProtection string    `json:"key_protection"`
	Attested      bool      `json:"attested"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

type SignRequest struct {
	DeviceID     string   `json:"device_id"`
	SSHPublicKey string   `json:"ssh_public_key"` // key to certify, authorized_keys format
	Principals   []string `json:"principals,omitempty"`
	Timestamp    int64    `json:"timestamp"`
	Proof        string   `json:"proof"` // device key signature over SignMessage
}

type SignResponse struct {
	Certificate string    `json:"certificate"` // authorized_keys format (…-cert-v01@openssh.com)
	Serial      uint64    `json:"serial,string"`
	Principals  []string  `json:"principals"`
	ValidUntil  time.Time `json:"valid_until"`
	UserCA      string    `json:"user_ca"`
	HostCA      string    `json:"host_ca,omitempty"` // for @cert-authority in known_hosts
}

type ErrorResponse struct {
	Error string `json:"error"`
}

// MaxClockSkew bounds how old a proof timestamp may be.
const MaxClockSkew = 2 * time.Minute

func EnrollMessage(ts int64, devicePub ssh.PublicKey) []byte {
	return []byte("sshtrust-enroll-v1\n" + strconv.FormatInt(ts, 10) + "\n" +
		base64.StdEncoding.EncodeToString(devicePub.Marshal()))
}

func SignMessage(ts int64, deviceID string, sshPub ssh.PublicKey) []byte {
	return []byte("sshtrust-sign-v1\n" + strconv.FormatInt(ts, 10) + "\n" + deviceID + "\n" +
		base64.StdEncoding.EncodeToString(sshPub.Marshal()))
}

// Prove signs msg with the device key and returns the base64 proof.
func Prove(device ssh.Signer, msg []byte) (string, error) {
	sig, err := device.Sign(rand.Reader, msg)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), nil
}

// VerifyProof checks freshness and the device signature.
func VerifyProof(devicePub ssh.PublicKey, msg []byte, ts int64, proof string, now time.Time) error {
	t := time.Unix(ts, 0)
	if d := now.Sub(t); d > MaxClockSkew || d < -MaxClockSkew {
		return fmt.Errorf("proof timestamp outside ±%s", MaxClockSkew)
	}
	raw, err := base64.StdEncoding.DecodeString(proof)
	if err != nil {
		return errors.New("proof is not base64")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return errors.New("proof is not an SSH signature")
	}
	return devicePub.Verify(msg, &sig)
}
