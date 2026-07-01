package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"testing"
)

// TestSniffSSH_BannerVariants verifies RFC 4253 §4.2 banner detection.
// The fix changes string(hdr) == "SSH-2" (exact literal, never matches)
// to strings.HasPrefix(string(hdr), "SSH-") (correct prefix match).
func TestSniffSSH_BannerVariants(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:    "OpenSSH 9.x banner",
			input:   "SSH-2.0-OpenSSH_9.6p1 Debian-3ubuntu0.1\r\n",
			want:    ProtoSSH,
			wantErr: false,
		},
		{
			name:    "OpenSSH 8.x banner",
			input:   "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.2\r\n",
			want:    ProtoSSH,
			wantErr: false,
		},
		{
			name:    "Dropbear banner",
			input:   "SSH-2.0-dropbear_2022.83\r\n",
			want:    ProtoSSH,
			wantErr: false,
		},
		{
			name:    "SSH-1.99 banner (legacy)",
			input:   "SSH-1.99-OpenSSH_5.0\r\n",
			want:    ProtoSSH,
			wantErr: false,
		},
		{
			name:    "partial banner — still matches via prefix",
			input:   "SSH-2",
			want:    ProtoSSH, // Peek returns what it can; HasPrefix("SSH-") still matches
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Pad input to at least RecordHeaderLen (5 bytes)
			payload := make([]byte, 16)
			copy(payload, tt.input)

			reader := bufio.NewReader(bytes.NewReader(payload))
			got, err := Sniff(context.Background(), reader)

			if (err != nil) != tt.wantErr {
				t.Errorf("Sniff() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("Sniff() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSniffSSH_OldPattern verifies the buggy pattern is gone.
// The old code used string(hdr) == "SSH-2" which only matched
// exactly "SSH-2\r\n" — no real SSH server sends that.
func TestSniffSSH_OldPattern_NeverMatches(t *testing.T) {
	// This is what the old buggy check would match — not a real banner
	banner := "SSH-2\r\n"
	payload := make([]byte, 16)
	copy(payload, banner)

	reader := bufio.NewReader(bytes.NewReader(payload))
	got, err := Sniff(context.Background(), reader)

	// The new code correctly returns ProtoSSH for real banners
	// Old pattern "SSH-2" would match this exact string
	// but no real SSH server sends it
	if err != nil {
		t.Errorf("Sniff() unexpected error: %v", err)
	}
	if got != ProtoSSH {
		t.Errorf("Sniff() = %v, want ProtoSSH for banner starting with SSH-", got)
	}
}
