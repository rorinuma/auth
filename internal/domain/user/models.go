package user

import (
	"fmt"
	"net/mail"
	"regexp"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/google/uuid"
)

type CustomClaims struct {
	jwt.RegisteredClaims
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
	TokenVersion int    `json:"token_version"`
	TokenType    string `json:"token_type"`
}

type TokenPair struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type RefreshTokenData struct {
	TokenID   string
	UserID    string
	ExpiresAt time.Time
	Revoked   bool
	CreatedAt time.Time
}

type EmailAddress struct {
	raw string
}

func ParseEmailAddress(candidate string) (EmailAddress, error) {
	if _, err := mail.ParseAddress(candidate); err != nil {
		return EmailAddress{}, NewEmailAddressFormatError(candidate)
	}

	return EmailAddress{raw: candidate}, nil
}

func (ea EmailAddress) String() string {
	return ea.raw
}

const (
	UsernameMinLen          = 3
	UsernameMaxLen          = 16
	UsernamePatternTemplate = "^[a-zA-Z0-9_]{%d,%d}$"
)

var (
	usernamePattern = fmt.Sprintf(UsernamePatternTemplate, UsernameMinLen, UsernameMaxLen)
	usernameRegex   = regexp.MustCompile(fmt.Sprintf(UsernamePatternTemplate, UsernameMinLen, UsernameMaxLen))
)

type Username struct {
	raw string
}

func ParseUsername(candidate string) (Username, error) {
	if len(candidate) < UsernameMinLen {
		return Username{}, NewUsernameTooShortError()
	}
	if len(candidate) > UsernameMaxLen {
		return Username{}, NewUsernameTooLongError()
	}
	if !usernameRegex.MatchString(candidate) {
		return Username{}, NewUsernameFormatError()
	}

	return Username{raw: candidate}, nil
}

func (u Username) String() string {
	return u.raw
}

const (
	PasswordMinLen = 8
	PasswordMaxLen = 72
)

type PasswordHash struct {
	bytes []byte
}

func ParsePassword(candidate string) (PasswordHash, error) {
	return parsePassword(candidate, bcryptHash)
}

func parsePassword(candidate string, hasher passwordHasher) (PasswordHash, error) {
	if err := validatePasswordCandidate(candidate); err != nil {
		return PasswordHash{}, err
	}

	hash, err := hasher(candidate)
	if err != nil {
		return PasswordHash{}, err
	}

	return hash, nil
}

func validatePasswordCandidate(candidate string) error {
	if len(candidate) < PasswordMinLen {
		return NewPasswordTooShortError()
	}
	if len(candidate) > PasswordMaxLen {
		return NewPasswordTooLongError()
	}
	return nil
}

func NewPasswordHashFromTrustedSource(raw []byte) PasswordHash {
	return PasswordHash{bytes: raw}
}

func (ph PasswordHash) Bytes() []byte {
	return ph.bytes
}

func (ph PasswordHash) String() string {
	return "{REDACTED}"
}

func (ph PasswordHash) GoString() string {
	return "PasswordHash{bytes:REDACTED}"
}

type passwordHasher func(candidate string) (PasswordHash, error)

func bcryptHash(candidate string) (PasswordHash, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(candidate), bcrypt.DefaultCost)
	if err != nil {
		return PasswordHash{}, fmt.Errorf("hash password: %w", err)
	}
	return NewPasswordHashFromTrustedSource(hash), nil
}

type passwordComparator func(hash PasswordHash, candidate string) error

func bcryptCompare(hash PasswordHash, candidate string) error {
	if err := bcrypt.CompareHashAndPassword(hash.bytes, []byte(candidate)); err != nil {
		return &AuthError{Cause: err}
	}
	return nil
}

type User struct {
	id           uuid.UUID
	username     Username
	email        EmailAddress
	passwordHash PasswordHash
}

func NewUser(
	id uuid.UUID,
	username Username,
	email EmailAddress,
	passwordHash PasswordHash,
) *User {
	return &User{
		id:           id,
		username:     username,
		email:        email,
		passwordHash: passwordHash,
	}
}

func (u *User) ID() uuid.UUID {
	return u.id
}

func (u *User) Username() Username {
	return u.username
}

func (u *User) Email() EmailAddress {
	return u.email
}

func (u *User) PasswordHash() PasswordHash {
	return u.passwordHash
}

type RegistrationRequest struct {
	email        EmailAddress
	username     Username
	passwordHash PasswordHash
}

func NewRegistrationRequest(
	username Username, email EmailAddress, passwordHash PasswordHash,
) *RegistrationRequest {
	return &RegistrationRequest{
		username:     username,
		email:        email,
		passwordHash: passwordHash,
	}
}

func ParseRegistrationRequest(usernameCandidate, emailCandidate, passwordCandidate string) (*RegistrationRequest, error) {
	username, err := ParseUsername(usernameCandidate)
	if err != nil {
		return nil, err
	}

	email, err := ParseEmailAddress(emailCandidate)
	if err != nil {
		return nil, err
	}

	passwordHash, err := ParsePassword(passwordCandidate)
	if err != nil {
		return nil, err
	}

	return NewRegistrationRequest(username, email, passwordHash), nil
}

func (r *RegistrationRequest) Username() Username {
	return r.username
}

func (r *RegistrationRequest) Email() EmailAddress {
	return r.email
}

func (r *RegistrationRequest) PasswordHash() PasswordHash {
	return r.passwordHash
}

type AuthRequest struct {
	email             EmailAddress
	passwordCandidate string
}

func NewAuthRequest(email EmailAddress, passwordCandidate string) *AuthRequest {
	return &AuthRequest{
		email:             email,
		passwordCandidate: passwordCandidate,
	}
}

func ParseAuthRequest(emailCandidate string, passwordCandidate string) (*AuthRequest, error) {
	email, err := ParseEmailAddress(emailCandidate)
	if err != nil {
		return nil, NewEmailAddressFormatError(emailCandidate)
	}

	return NewAuthRequest(email, passwordCandidate), nil
}

func (ar *AuthRequest) Email() EmailAddress {
	return ar.email
}

func (ar *AuthRequest) PasswordCandidate() string {
	return ar.passwordCandidate
}
