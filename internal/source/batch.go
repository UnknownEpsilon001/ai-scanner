package source

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type blobResult struct {
	data       []byte
	diagnostic string
}

func (r Repository) populate(selections ...*gitSelection) {
	ids := make([]string, 0, len(configPaths)*len(selections))
	seen := make(map[string]bool)
	for _, selection := range selections {
		for _, path := range configPaths {
			id, ok := selection.objects[path]
			if ok && !seen[id] {
				ids = append(ids, id)
				seen[id] = true
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	blobs := r.blobs(ids)
	for _, selection := range selections {
		for _, path := range configPaths {
			id, exists := selection.objects[path]
			if !exists {
				continue
			}
			blob, ok := blobs[id]
			switch {
			case !ok:
				selection.snapshot.add(path, "could not read the configuration blob")
			case blob.diagnostic != "":
				selection.snapshot.add(path, blob.diagnostic)
			default:
				selection.snapshot.Files[path] = blob.data
			}
		}
	}
}

func (r Repository) blobs(ids []string) map[string]blobResult {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := gitCommand(ctx, r.root, "cat-file", "--batch-command")
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return nil
	}
	reader := bufio.NewReader(output)
	results := make(map[string]blobResult, len(ids))
	for _, id := range ids {
		result, err := readBlob(input, reader, id)
		if err != nil {
			cancel()
			break
		}
		results[id] = result
	}
	input.Close()
	cmd.Wait()
	return results
}

func readBlob(input io.Writer, reader *bufio.Reader, id string) (blobResult, error) {
	if _, err := hex.DecodeString(id); err != nil || (len(id) != 40 && len(id) != 64) {
		return blobResult{diagnostic: "Git returned an invalid object ID"}, nil
	}
	if _, err := fmt.Fprintf(input, "info %s\n", id); err != nil {
		return blobResult{}, err
	}
	size, ok, err := readBlobHeader(reader, id)
	if err != nil {
		return blobResult{}, err
	}
	if !ok {
		return blobResult{diagnostic: "configuration object is missing or is not a blob"}, nil
	}
	if size > maxConfigBytes {
		return blobResult{diagnostic: fmt.Sprintf("configuration exceeds the %d-byte limit", maxConfigBytes)}, nil
	}

	if _, err := fmt.Fprintf(input, "contents %s\n", id); err != nil {
		return blobResult{}, err
	}
	contentSize, ok, err := readBlobHeader(reader, id)
	if err != nil {
		return blobResult{}, err
	}
	if !ok || contentSize != size {
		return blobResult{}, errors.New("unexpected Git blob contents header")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		return blobResult{}, err
	}
	if end, err := reader.ReadByte(); err != nil || end != '\n' {
		return blobResult{}, errors.New("unexpected end of Git blob contents")
	}
	return blobResult{data: data}, nil
}

func readBlobHeader(reader *bufio.Reader, id string) (int64, bool, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return 0, false, err
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 || fields[0] != id {
		return 0, false, errors.New("unexpected Git blob header")
	}
	if len(fields) != 3 || fields[1] != "blob" {
		return 0, false, nil
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		return 0, false, errors.New("invalid Git blob size")
	}
	return size, true, nil
}
