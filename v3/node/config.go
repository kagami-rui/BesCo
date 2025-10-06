package main

import (
	"gopkg.in/yaml.v2"
	"os"
)

type Config struct {
	PrivateKeyPath    string   `yaml:"private_key_path"`
	BroadcastKeyPath  string   `yaml:"broadcast_key_path"`
	PublicKeyPathList []string `yaml:"public_key_path_list"`

	Index       int `yaml:"index"`
	LeaderIndex int `yaml:"leader_index"`
	ClientIndex int `yaml:"client_index"`

	MaxIndex int `yaml:"max_index"`

	NodeIPList      []string `yaml:"node_ip_list"`
	NodePortList    []int    `yaml:"node_port_list"`
	NodeAddressList []string `yaml:"node_address_list"`

	RequestLength        int   `yaml:"request_length"`
	ReportM0Length       int   `yaml:"report_m0_length"`
	ReportM1Length       int   `yaml:"report_m1_length"`
	ReportGenerationNano int64 `yaml:"report_generation_nano"`
	ReportCheckNano      int64 `yaml:"report_check_nano"`

	LogLevel string `yaml:"log_level"`
}

func NewConfig(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	config := new(Config)
	decoder := yaml.NewDecoder(file)
	err = decoder.Decode(config)
	if err != nil {
		return nil, err
	}
	return config, nil
}
