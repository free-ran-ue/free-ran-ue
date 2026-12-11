package backend

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateXnDialTarget(t *testing.T) {
	assert.NoError(t, validateXnDialTarget("10.0.1.4", 31415))
	assert.Error(t, validateXnDialTarget("", 31415))
	assert.Error(t, validateXnDialTarget("0.0.0.0", 31415))
	assert.Error(t, validateXnDialTarget("not-an-ip", 31415))
	assert.Error(t, validateXnDialTarget("10.0.1.4", 0))
}
