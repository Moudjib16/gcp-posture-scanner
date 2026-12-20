package gcp

import (
	"context"
	"fmt"
	"net/http"

	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	"google.golang.org/api/storage/v1"
)

// Client bundles the read-only GCP REST clients used by posture rules.
// None of the rules mutate cloud resources.
type Client struct {
	ProjectID string
	Storage   *storage.Service
	Compute   *compute.Service
	CRM       *cloudresourcemanager.Service
	IAM       *iam.Service
}

// NewClient builds a read-only GCP client authenticated via Application Default Credentials.
func NewClient(ctx context.Context, projectID string, extraOpts ...option.ClientOption) (*Client, error) {
	if projectID == "" {
		return nil, fmt.Errorf("project ID must not be empty")
	}

	opts := append([]option.ClientOption{
		option.WithScopes(
			"https://www.googleapis.com/auth/cloud-platform.read-only",
		),
	}, extraOpts...)

	return newWithOptions(ctx, projectID, opts...)
}

// NewTestClient creates a Client pointed at a local httptest server with auth disabled.
func NewTestClient(ctx context.Context, projectID, baseURL string, httpClient *http.Client) (*Client, error) {
	opts := []option.ClientOption{
		option.WithEndpoint(baseURL),
		option.WithHTTPClient(httpClient),
		option.WithoutAuthentication(),
	}
	return newWithOptions(ctx, projectID, opts...)
}

func newWithOptions(ctx context.Context, projectID string, opts ...option.ClientOption) (*Client, error) {
	st, err := storage.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("init storage client: %w", err)
	}
	comp, err := compute.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("init compute client: %w", err)
	}
	crm, err := cloudresourcemanager.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("init resource manager client: %w", err)
	}
	iamSvc, err := iam.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("init iam client: %w", err)
	}

	return &Client{
		ProjectID: projectID,
		Storage:   st,
		Compute:   comp,
		CRM:       crm,
		IAM:       iamSvc,
	}, nil
}
