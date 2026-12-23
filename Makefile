SHELL := bash
ARGO_NS ?= argo

.PHONY: help check verify-catalog scan-images scan-changed check-image-refs check-item-metadata test-scan-scoring test-refresh-images test-cla-box

help: ## Show available targets
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

check: check-image-refs check-item-metadata test-scan-scoring test-refresh-images test-cla-box ## Run every offline check: both item consistency passes (ITEMS="a b" for a subset), the CVE gate scoring tests and the CLA box tests

verify-catalog: ## Apply + run catalog items against the Argo cluster in $$KUBECONFIG (ITEMS="a b" for a subset)
	./hack/verify-catalog.sh $(ITEMS)

scan-images: ## CVE-scan every digest-pinned catalog base image (IMAGES="ref ref" for a subset); needs trivy
	./hack/scan-images.sh $(IMAGES)

scan-changed: ## CVE-scan only the images this branch changes against BASE (default main); needs trivy
	./hack/scan-changed-images.sh $(BASE)

check-image-refs: ## Check each item's template.yaml and metadata.yaml name the same images (ITEMS="a b" for a subset)
	./hack/check-image-refs.sh $(ITEMS)

check-item-metadata: ## Check each item's version, category and local support agree across its two files and its changelog (ITEMS="a b" for a subset)
	./hack/check-item-metadata.sh $(ITEMS)

test-scan-scoring: ## Test how scan-images.sh scores a record, on fixtures (CASES="a b" for a subset); stubs trivy and crane, pulls nothing
	./hack/test-scan-scoring.sh $(CASES)

test-cla-box: ## Test hack/cla-box.sh, which decides the cla status, on fixtures; touches nothing
	./hack/test-cla-box.sh
